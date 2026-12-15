#include <Arduino.h>
#include <stdlib.h>
#include <string.h>

extern "C" {
#include "mkv_core.h"
}

static const size_t BLOCK_SIZE = 16;
static const size_t MAX_COMMAND_LENGTH = 160;
static const unsigned long MAX_ITERATIONS = 1000000;
static const char *READY_LINE = "READY MKV_CORE_TEST";

static char commandBuffer[MAX_COMMAND_LENGTH];
static size_t commandLength = 0;
static bool commandOverflow = false;

static int hexValue(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parseHex(const char *text, unsigned char *output, size_t length) {
    if (strlen(text) != length * 2) return false;
    for (size_t i = 0; i < length; ++i) {
        int high = hexValue(text[i * 2]);
        int low = hexValue(text[i * 2 + 1]);
        if (high < 0 || low < 0) return false;
        output[i] = static_cast<unsigned char>((high << 4) | low);
    }
    return true;
}

static void printHex(const unsigned char *data, size_t length) {
    for (size_t i = 0; i < length; ++i) {
        Serial.printf("%02x", data[i]);
    }
}

static void processCommand(char *line) {
    char *operation = strtok(line, " \t");
    char *keyText = strtok(nullptr, " \t");
    char *plainText = strtok(nullptr, " \t");
    char *iterationsText = strtok(nullptr, " \t");
    char *extra = strtok(nullptr, " \t");
    if (operation == nullptr || strcmp(operation, "RUN") != 0 ||
        keyText == nullptr || plainText == nullptr ||
        iterationsText == nullptr || extra != nullptr) {
        Serial.println("ERROR expected: RUN <key_hex> <plain_hex> <iterations>");
        return;
    }

    size_t keyLength = strlen(keyText) / 2;
    if ((keyLength != 16 && keyLength != 24 && keyLength != 32) ||
        strlen(keyText) != keyLength * 2) {
        Serial.println("ERROR key must be 16, 24, or 32 bytes of hex");
        return;
    }

    char *end = nullptr;
    unsigned long iterations = strtoul(iterationsText, &end, 10);
    if (end == iterationsText || *end != '\0' ||
        iterations == 0 || iterations > MAX_ITERATIONS) {
        Serial.println("ERROR iterations out of range");
        return;
    }

    alignas(4) unsigned char key[32] = {};
    alignas(4) unsigned char plain[BLOCK_SIZE] = {};
    alignas(4) unsigned char cipher[BLOCK_SIZE] = {};
    alignas(4) unsigned char recovered[BLOCK_SIZE] = {};
    alignas(4) unsigned int roundKeys[100] = {};
    alignas(4) unsigned int inverseRoundKeys[100] = {};

    if (!parseHex(keyText, key, keyLength) ||
        !parseHex(plainText, plain, BLOCK_SIZE)) {
        Serial.println("ERROR invalid hex input");
        return;
    }

    const int keyLengthBits = static_cast<int>(keyLength * 8);
    if (!KeyExpansion128(keyLengthBits, key, roundKeys) ||
        !InvKeyExpansion128(keyLengthBits, key, inverseRoundKeys)) {
        Serial.println("ERROR key expansion failed");
        return;
    }

    unsigned long start = micros();
    for (unsigned long i = 0; i < iterations; ++i) {
        if (!EncryptOneBlock128(keyLengthBits, roundKeys, plain, cipher)) {
            Serial.println("ERROR encryption failed");
            return;
        }
    }
    unsigned long encryptElapsed = micros() - start;

    start = micros();
    for (unsigned long i = 0; i < iterations; ++i) {
        if (!DecryptOneBlock128(
                keyLengthBits, inverseRoundKeys, cipher, recovered)) {
            Serial.println("ERROR decryption failed");
            return;
        }
    }
    unsigned long decryptElapsed = micros() - start;

    Serial.print("RESULT ");
    printHex(cipher, BLOCK_SIZE);
    Serial.print(' ');
    printHex(recovered, BLOCK_SIZE);
    Serial.printf(" %.3f %.3f\n",
                  static_cast<double>(encryptElapsed) / iterations,
                  static_cast<double>(decryptElapsed) / iterations);
}

void setup() {
    Serial.begin(115200);
    delay(1000);
    Serial.println(READY_LINE);
}

void loop() {
    while (Serial.available() > 0) {
        char c = static_cast<char>(Serial.read());
        if (c == '\r') continue;

        if (c == '\n') {
            if (commandOverflow) {
                Serial.println("ERROR command too long");
            } else {
                commandBuffer[commandLength] = '\0';
                processCommand(commandBuffer);
            }
            commandLength = 0;
            commandOverflow = false;
            continue;
        }

        if (commandLength + 1 < MAX_COMMAND_LENGTH) {
            commandBuffer[commandLength++] = c;
        } else {
            commandOverflow = true;
        }
    }
}
