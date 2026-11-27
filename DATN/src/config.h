#pragma once

#ifndef DEVICE_ID
#define DEVICE_ID 1
#endif

#define WIFI_SSID       "RedmiNote11"
#define WIFI_PASS       "12345678"

/*
 * Mặc định dùng HTTPS.
 * Chỉ bật LAB_HTTP=1 khi chạy kich ban 2/3 để quan sát JSON ở tầng ứng dụng.
 */
#ifndef LAB_HTTP
#define LAB_HTTP 1
#endif

#if LAB_HTTP
#define SERVER_URL "http://192.168.190.15:8080/api/telemetry"
#else
#define SERVER_URL "https://192.168.190.15:8443/api/telemetry"
#endif

#define MKV_MASTER_KEY_HEX \
  "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

#define LAB_INSECURE_TLS 1