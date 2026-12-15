#!/usr/bin/env bash
set -e
mkdir -p certs
SERVER_IP=${1:-192.168.190.15} 

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout certs/server.key \
  -out certs/server.crt \
  -days 3650 \
  -subj "/C=VN/ST=Hanoi/L=Hanoi/O=IoT Lab/OU=Security/CN=${SERVER_IP}" \
  -addext "subjectAltName=DNS:${SERVER_IP},IP:${SERVER_IP}" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=digitalSignature,keyEncipherment,keyCertSign" \
  -addext "extendedKeyUsage=serverAuth"
echo "Đã tạo xong cert mới cho IP ${SERVER_IP}"
