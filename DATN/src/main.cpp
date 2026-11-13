#include <Arduino.h>
#include <WiFi.h>
#include <HTTPClient.h>
#include <time.h>
#include "mkv_core.h"
#include "mkv_ccm.h"
#include "config.h"

/* Khóa chính căn lề 4 byte vì lõi MKV đọc khóa qua con trỏ u32 */
alignas(4) const uint8_t g_master_key[32] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
    0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F
};

uint32_t g_session_id = 0;   /* 24 bit */
uint32_t g_counter    = 0;

static mkv_ccm_ctx_t g_ccm;
static int           g_keylen = MKV_KEYLEN;
static bool          g_sending = false;
static uint32_t      g_retry_delay_ms = SEND_INTERVAL_MS;
static unsigned long g_next_send_ms = 0;

static_assert(sizeof(DEVICE_ID6_STR) - 1 == CCM_DEVID_LEN,
              "DEVICE_ID6_STR phai dai dung 6 byte");

/* ---------- Wi-Fi, thời gian ---------- */
static bool ensure_wifi_connected(uint32_t timeout_ms = 15000) {
    if (WiFi.status() == WL_CONNECTED) return true;
    Serial.println("[NET] Wi-Fi disconnected; reconnecting...");
    WiFi.reconnect();
    const unsigned long started = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - started < timeout_ms) delay(250);
    if (WiFi.status() != WL_CONNECTED) {
        Serial.println("[NET] Wi-Fi reconnect timed out");
        return false;
    }
    Serial.printf("[NET] Wi-Fi reconnected. IP: %s\n", WiFi.localIP().toString().c_str());
    return true;
}

static bool time_is_synced(void) { return time(nullptr) > 1700000000L; }

static bool sync_time(uint32_t timeout_ms) {
    configTime(0, 0, NTP_SERVER);
    const unsigned long started = millis();
    while (!time_is_synced() && millis() - started < timeout_ms) delay(200);
    return time_is_synced();
}

/* ---------- Base64 ---------- */
static void to_base64(const uint8_t *in, size_t len, char *out) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0, o = 0;
    while (i + 3 <= len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i+1] << 8) | in[i+2];
        out[o++] = tbl[(v >> 18) & 0x3F];
        out[o++] = tbl[(v >> 12) & 0x3F];
        out[o++] = tbl[(v >>  6) & 0x3F];
        out[o++] = tbl[ v        & 0x3F];
        i += 3;
    }
    if (i < len) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < len) v |= (uint32_t)in[i+1] << 8;
        out[o++] = tbl[(v >> 18) & 0x3F];
        out[o++] = tbl[(v >> 12) & 0x3F];
        out[o++] = (i + 1 < len) ? tbl[(v >> 6) & 0x3F] : '=';
        out[o++] = '=';
    }
    out[o] = '\0';
}

/* ---------- Metadata ---------- */
static int key_size_bits(int keylen) {
    return keylen == KeyLen128 ? 128 : (keylen == KeyLen192 ? 192 : 256);
}
static int round_count(int keylen) {
    return keylen == KeyLen128 ? Round128 : (keylen == KeyLen192 ? Round192 : Round256);
}
static uint8_t key_size_index(int keylen) {
    return keylen == KeyLen128 ? 0 : (keylen == KeyLen192 ? 1 : 2);
}

/* ---------- Bản rõ JSON ---------- */
static int generate_plaintext(char *buf, size_t maxlen, uint32_t msg_id, uint32_t ts) {
    float t = 20.0f + (float)(esp_random() % 2000) / 100.0f;
    float h = 40.0f + (float)(esp_random() % 5000) / 100.0f;
    int n = snprintf(buf, maxlen,
        "{\"device_id\":\"%s\",\"timestamp\":%u,"
        "\"temperature\":%.1f,\"humidity\":%.1f,"
        "\"mkv_version\":\"MKV-128\",\"key_size\":%d,"
        "\"rounds\":%d,\"mode\":\"CCM\",\"message_id\":%u}",
        DEVICE_ID_STR, (unsigned)ts, t, h,
        key_size_bits(g_keylen), round_count(g_keylen), (unsigned)msg_id);
    if (n < 0 || (size_t)n >= maxlen) return 0;
    return n;
}

/* ---------- AAD 17 byte: DeviceID(6) | Timestamp(4) | MsgID(4) | Version(1) | KeySize(1) | Mode(1) ---------- */
#define AAD_LEN 17
static void build_aad(uint8_t *aad, const uint8_t *dev_id6, uint32_t ts, uint32_t msg_id) {
    memcpy(aad, dev_id6, CCM_DEVID_LEN);
    aad[6]  = (uint8_t)(ts >> 24);     aad[7]  = (uint8_t)(ts >> 16);
    aad[8]  = (uint8_t)(ts >> 8);      aad[9]  = (uint8_t)(ts);
    aad[10] = (uint8_t)(msg_id >> 24); aad[11] = (uint8_t)(msg_id >> 16);
    aad[12] = (uint8_t)(msg_id >> 8);  aad[13] = (uint8_t)(msg_id);
    aad[14] = 0x01;                    /* mkv_version: MKV-128 */
    aad[15] = key_size_index(g_keylen);
    aad[16] = 0x01;                    /* mode: CCM */
}

/* ---------- Phiên và khóa ---------- */
static void new_session(void) {
    g_session_id = esp_random() & 0xFFFFFF;   /* 3 byte */
    g_counter    = 0;
    Serial.printf("Session ID = 0x%06X, counter = 0\n", (unsigned)g_session_id);
}

static bool set_keylen(int keylen) {
    mkv_ccm_ctx_t tmp;
    if (!mkv_ccm_init(&tmp, g_master_key, keylen)) return false;
    g_ccm = tmp;
    g_keylen = keylen;
    new_session();   /* đổi khóa thì bắt đầu phiên mới, counter về 0 */
    Serial.printf("Key length: %d bits, Rounds: %d\n",
                  key_size_bits(g_keylen), round_count(g_keylen));
    return true;
}

static void print_menu(void) {
    Serial.println();
    Serial.println("========== MKV-CCM MENU ==========");
    Serial.println("1 - Chon khoa 128 bit");
    Serial.println("2 - Chon khoa 192 bit");
    Serial.println("3 - Chon khoa 256 bit");
    Serial.printf("s - %s gui du lieu tu dong\n", g_sending ? "Tat" : "Bat");
    Serial.println("r - Tao phien moi");
    Serial.println("t - Kiem tra core MKV theo test vector TCVN");
    Serial.println("i - Hien thi trang thai hien tai");
    Serial.println("h - Hien thi menu nay");
    Serial.println("==================================");
    Serial.print("Nhap lua chon (1/2/3/s/r/t/i/h): ");
}

static void print_status(void) {
    const bool wifi_connected = WiFi.status() == WL_CONNECTED;
    const time_t now = time(nullptr);

    Serial.println();
    Serial.println("========== TRANG THAI HIEN TAI ==========");
    Serial.printf("Khoa MKV       : %d bit, %d vong\n",
                  key_size_bits(g_keylen), round_count(g_keylen));
    Serial.printf("Session ID     : 0x%06X\n", (unsigned)g_session_id);
    Serial.printf("Counter        : %lu\n", (unsigned long)g_counter);
    Serial.printf("Gui tu dong    : %s\n", g_sending ? "BAT" : "TAT");
    Serial.printf("Wi-Fi          : %s\n", wifi_connected ? "DA KET NOI" : "MAT KET NOI");
    if (wifi_connected) {
        Serial.printf("IP             : %s\n", WiFi.localIP().toString().c_str());
    }
    Serial.printf("NTP            : %s\n", time_is_synced() ? "DA DONG BO" : "CHUA DONG BO");
    if (time_is_synced()) {
        Serial.printf("Unix time      : %ld\n", (long)now);
    }
    Serial.printf("May chu        : %s\n", SERVER_URL);
    Serial.println("==========================================");
}

static void print_hex_bytes(const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        Serial.printf("%02X%s", data[i], i + 1 < len ? " " : "");
    }
    Serial.println();
}

/* ---------- Kiểm tra core MKV theo test vector TCVN (phím t) ---------- */
static void run_core_selftest(void) {
    static const int key_lengths[] = {KeyLen128, KeyLen192, KeyLen256};
    static const char *const vector_names[] = {
        "A.1.1 MKV-128/128 (7 vong)",
        "A.1.2 MKV-128/192 (8 vong)",
        "A.1.3 MKV-128/256 (9 vong)"
    };
    alignas(4) static const uint8_t key[32] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
        0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F
    };
    alignas(4) static const uint8_t plaintext[BlockLength] = {
        0xFF,0xEE,0xDD,0xCC,0xBB,0xAA,0x99,0x88,
        0x77,0x66,0x55,0x44,0x33,0x22,0x11,0x00
    };
    static const uint8_t expected[3][BlockLength] = {
        {0xF2,0x79,0x5E,0xCB,0xA8,0xF4,0xD8,0x87,0xF5,0x39,0xEE,0x8D,0x8D,0xF1,0x14,0x1D},
        {0xD8,0xE0,0xA9,0xA2,0x99,0x4B,0x46,0x22,0xD8,0x37,0x67,0x6B,0x7A,0x54,0xBF,0xE2},
        {0x89,0x3F,0x15,0x62,0x5E,0x29,0x41,0x40,0x02,0x72,0x5C,0x12,0x78,0x1A,0x7A,0x34}
    };
    uint32_t encrypt_keys[80] __attribute__((aligned(4)));
    uint32_t decrypt_keys[80] __attribute__((aligned(4)));
    uint8_t ciphertext[BlockLength] __attribute__((aligned(4)));
    uint8_t recovered[BlockLength] __attribute__((aligned(4)));
    uint8_t input[BlockLength] __attribute__((aligned(4)));
    bool all_passed = true;

    Serial.println();
    Serial.println("\nTEST VECTOR MKV-128 - TCVN 14263:2024");
    Serial.println("======================================");
    for (size_t i = 0; i < sizeof(key_lengths) / sizeof(key_lengths[0]); i++) {
        const int keylen = key_lengths[i];
        bool enc_schedule_ok = KeyExpansion128(keylen, key, encrypt_keys);
        bool dec_schedule_ok = InvKeyExpansion128(keylen, key, decrypt_keys);
        memcpy(input, plaintext, BlockLength);
        memset(ciphertext, 0, sizeof(ciphertext));
        memset(recovered, 0, sizeof(recovered));

        unsigned long encrypt_start = micros();
        bool encrypt_ran = enc_schedule_ok
                        && EncryptOneBlock128(keylen, encrypt_keys, input, ciphertext);
        unsigned long encrypt_time = micros() - encrypt_start;
        bool encrypt_ok = encrypt_ran
                       && memcmp(ciphertext, expected[i], BlockLength) == 0;

        unsigned long decrypt_start = micros();
        bool decrypt_ran = encrypt_ran && dec_schedule_ok
                        && DecryptOneBlock128(keylen, decrypt_keys, ciphertext, recovered);
        unsigned long decrypt_time = micros() - decrypt_start;
        bool decrypt_ok = decrypt_ran
                       && memcmp(recovered, plaintext, BlockLength) == 0;

        Serial.printf("\n[%s]", vector_names[i]);
        Serial.printf("  Key length: %d bit\n", keylen);
        Serial.print("  Key        : ");
        print_hex_bytes(key, (size_t)keylen / 8);
        Serial.print("  Plaintext  : ");
        print_hex_bytes(plaintext, BlockLength);
        Serial.print("  Expected   : ");
        print_hex_bytes(expected[i], BlockLength);
        Serial.print("  Actual     : ");
        print_hex_bytes(ciphertext, BlockLength);
        Serial.printf("  Encrypt time: %lu us\n", encrypt_time);
        Serial.printf("  Encrypt OK : %s\n", encrypt_ok ? "PASS" : "FAIL");
        Serial.printf("  Decrypt time: %lu us\n", decrypt_time);
        Serial.printf("  Decrypt OK : %s\n", decrypt_ok ? "PASS" : "FAIL");

        all_passed = all_passed && encrypt_ok && decrypt_ok;
    }
    Serial.printf("\nOverall result: %s\n", all_passed ? "PASS" : "FAIL");
}

/* ---------- Gửi một bản tin ---------- */
static bool send_one_message(void) {
    if (!ensure_wifi_connected()) return false;
    if (!time_is_synced() && !sync_time(NTP_SYNC_TIMEOUT_MS)) {
        Serial.println("[ERR] Chua dong bo gio NTP, khong gui (timestamp se sai)");
        return false;
    }
    if (g_counter == 0xFFFFFFFFu) new_session();   /* không bao giờ lặp (K, nonce) */

    uint32_t msg_id    = g_counter++;
    uint32_t timestamp = (uint32_t)time(nullptr);   /* Unix time, giây */

    char plaintext[300];
    int n = generate_plaintext(plaintext, sizeof(plaintext), msg_id, timestamp);
    uint8_t ct[256];
    if (n <= 0 || (size_t)n > sizeof(ct)) {
        Serial.println("[ERR] plaintext too long");
        return false;
    }
    size_t pt_len = (size_t)n;

    uint8_t dev_id6[CCM_DEVID_LEN];
    memcpy(dev_id6, DEVICE_ID6_STR, CCM_DEVID_LEN);

    uint8_t nonce[CCM_NONCE_LEN];
    mkv_ccm_generate_nonce(nonce, dev_id6, g_session_id, msg_id);

    uint8_t aad[AAD_LEN];
    build_aad(aad, dev_id6, timestamp, msg_id);

    uint8_t tag[CCM_TAG_LEN];
    unsigned long t0 = micros();
    int rc = mkv_ccm_encrypt(&g_ccm, nonce, aad, sizeof(aad),
                             (const uint8_t*)plaintext, pt_len, ct, tag);
    unsigned long t_enc = micros() - t0;
    if (!rc) { Serial.println("[ERR] encrypt failed"); return false; }

    char nonce_b64[32], ct_b64[400], tag_b64[32], aad_b64[32];
    to_base64(nonce, CCM_NONCE_LEN, nonce_b64);
    to_base64(ct, pt_len, ct_b64);
    to_base64(tag, CCM_TAG_LEN, tag_b64);
    to_base64(aad, sizeof(aad), aad_b64);

    char json[800];
    snprintf(json, sizeof(json),
        "{\"device_id\":\"%s\",\"key_size\":%d,"
        "\"nonce\":\"%s\",\"ciphertext\":\"%s\","
        "\"tag\":\"%s\",\"aad\":\"%s\",\"mode\":\"CCM\"}",
        DEVICE_ID_STR, key_size_bits(g_keylen),
        nonce_b64, ct_b64, tag_b64, aad_b64);

    HTTPClient http;
    http.setConnectTimeout(5000);
    http.setTimeout(5000);
    if (!http.begin(SERVER_URL)) {
        Serial.println("[NET] Could not initialize HTTP connection");
        return false;
    }
    http.addHeader("Content-Type", "application/json");
    unsigned long th0 = micros();
    int code = http.POST((uint8_t*)json, strlen(json));
    unsigned long t_http = micros() - th0;

    Serial.println("\n=== New message ===");
    Serial.printf("Plaintext : %s\n", plaintext);
    Serial.printf("PT len    : %u\n", (unsigned)pt_len);
    Serial.printf("Msg ID    : %u\n", (unsigned)msg_id);
    Serial.printf("Timestamp : %u\n", (unsigned)timestamp);
    Serial.printf("Nonce(b64): %s\n", nonce_b64);
    Serial.printf("CT(b64)   : %s\n", ct_b64);
    Serial.printf("Tag(b64)  : %s\n", tag_b64);
    Serial.printf("AAD(b64)  : %s\n", aad_b64);
    Serial.printf("Encrypt   : %lu us\n", t_enc);
    Serial.printf("HTTP      : %lu us\n", t_http);
    Serial.printf("HTTP code : %d\n", code);
    if (code > 0) Serial.printf("Response  : %s\n", http.getString().c_str());
    else Serial.printf("[NET] HTTP transport error: %s\n", http.errorToString(code).c_str());
    http.end();
    return code >= 200 && code < 300;
}

/* ---------- Menu Serial ---------- */
static void handle_serial(void) {
    while (Serial.available()) {
        int ch = Serial.read();
        if (ch == '\r' || ch == '\n') continue;

        switch (ch) {
            case '1':
                if (!set_keylen(KeyLen128)) Serial.println("[ERR] Khong the chon khoa 128 bit");
                break;
            case '2':
                if (!set_keylen(KeyLen192)) Serial.println("[ERR] Khong the chon khoa 192 bit");
                break;
            case '3':
                if (!set_keylen(KeyLen256)) Serial.println("[ERR] Khong the chon khoa 256 bit");
                break;
            case 's': case 'S':
                g_sending = !g_sending;
                g_retry_delay_ms = SEND_INTERVAL_MS;
                g_next_send_ms = millis();
                Serial.printf("Auto send: %s\n", g_sending ? "ON" : "OFF");
                break;
            case 'r': case 'R': new_session(); break;
            case 't': case 'T': run_core_selftest(); break;
            case 'i': case 'I': print_status(); break;
            case 'h': case 'H':
                print_menu();
                continue;
            default:
                Serial.printf("\nLua chon '%c' khong hop le.\n", (char)ch);
                break;
        }
        Serial.print("Nhap lua chon (h = menu): ");
    }
}

void setup() {
    Serial.begin(115200);
    delay(1000);
    Serial.println("\n=== MKV-CCM ESP32 Client ===");
    if (!set_keylen(g_keylen)) {
        Serial.println("[FATAL] mkv_ccm_init failed");
        while (1) delay(1000);
    }
    Serial.println("MKV-CCM init OK");

    Serial.printf("Connecting to Wi-Fi: [%s]\n", WIFI_SSID);
    WiFi.mode(WIFI_STA);
    WiFi.setAutoReconnect(true);
    WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
    while (WiFi.status() != WL_CONNECTED) { Serial.print("."); delay(500); }
    Serial.printf("\nWi-Fi connected. IP: %s\n", WiFi.localIP().toString().c_str());

    /* esp_random() chi la nguon ngau nhien that khi Wi-Fi/BT dang bat: sinh lai session sau khi ket noi */
    new_session();

    if (sync_time(NTP_SYNC_TIMEOUT_MS)) Serial.printf("NTP OK, Unix time = %ld\n", (long)time(nullptr));
    else Serial.println("[WARN] NTP that bai, se thu lai khi gui");

    print_menu();
}

void loop() {
    handle_serial();
    if (g_sending && (long)(millis() - g_next_send_ms) >= 0) {
        if (send_one_message()) {
            g_retry_delay_ms = SEND_INTERVAL_MS;
        } else {
            Serial.printf("[NET] Retrying in %lu ms\n", (unsigned long)g_retry_delay_ms);
            g_retry_delay_ms = min(g_retry_delay_ms * 2, (uint32_t)60000);
        }
        g_next_send_ms = millis() + g_retry_delay_ms;
    }
    delay(10);
}