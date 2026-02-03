#!/bin/bash

clear
echo "======================================"
echo "   AI-SHST : AI SECURITY HUNTER TOOL"
echo "======================================"
echo " Author : RubanRaj AI Cyber Project"
echo " Version: 1.0"
echo "======================================"
echo ""

sleep 1

echo "[1/5] Running System Scanner..."
./scanner.sh
sleep 1

echo ""
echo "[2/5] Running AI Port Engine..."
python3 ai_engine.py
sleep 1

echo ""
echo "[3/5] Running AI Process Analyzer..."
python3 analyzer.py
sleep 1

echo ""
echo "[4/5] Generating Security Report..."
python3 report.py
sleep 1

echo ""
echo "[5/5] Running AI Alert System..."
python3 alert.py
sleep 1

echo ""
echo "======================================"
echo "   AI-SHST SECURITY SCAN COMPLETED"
echo "======================================"
echo " Reports  : reports/report.txt"
echo " Alerts   : alerts/alert.log"
echo " Logs     : data/"
echo "======================================"
echo " SYSTEM STATUS : MONITORED BY AI"
echo "======================================"
