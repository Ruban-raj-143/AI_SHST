#!/bin/bash

BASE_DIR=$(dirname "$(realpath "$0")")

echo "=============================="
echo " AI-SHST : System Scanner"
echo "=============================="

echo "[+] Scanning open ports..."
ss -tulnp > "$BASE_DIR/data/ports.log"

echo "[+] Scanning running processes..."
ps aux > "$BASE_DIR/data/process.log"

echo "[+] Scanning active services..."
systemctl list-units --type=service > "$BASE_DIR/data/services.log"

echo "=============================="
echo " Scan Completed Successfully!"
echo " Logs saved in data folder"
echo "=============================="
