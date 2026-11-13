#pragma once
#include <stdint.h>
 
#define WIFI_SSID           "Phong_105"
#define WIFI_PASSWORD       "12345678"
#define SERVER_URL          "http://192.168.15.15:5000/api/data"
 
/* device_id gửi trong JSON */
#define DEVICE_ID_STR       "esp32-001"
/* Device ID đúng 6 byte đưa vào nonce và AAD. Phải khác nhau giữa các thiết bị. */
#define DEVICE_ID6_STR      "e32001"
 
/* Đồng bộ giờ Unix cho timestamp trong AAD (server kiểm tra cửa sổ 30 s) */
#define NTP_SERVER          "pool.ntp.org"
#define NTP_SYNC_TIMEOUT_MS 15000
 
/* Chọn 1 trong 3: KeyLen128 | KeyLen192 | KeyLen256 (có thể đổi lúc chạy bằng phím 1, 2, 3) */
#define MKV_KEYLEN          KeyLen128
#define SEND_INTERVAL_MS    5000
 
extern const uint8_t g_master_key[32];
extern uint32_t      g_session_id;
extern uint32_t      g_counter;
 
