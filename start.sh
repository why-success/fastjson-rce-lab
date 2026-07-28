#!/bin/bash
echo "================================================"
echo "  Fastjson 1.2.83 RCE Lab - CVE-2026-16723"
echo "  VULNERABLE ENVIRONMENT - SECURITY RESEARCH ONLY"
echo "================================================"
echo ""
echo "Starting on port 18080..."
echo ""
echo "Requirements: JDK 8 (for full RCE reproduction)"
echo "Endpoints:"
echo "  GET  http://127.0.0.1:18080/"
echo "  GET  http://127.0.0.1:18080/status"
echo "  POST http://127.0.0.1:18080/parse"
echo "  POST http://127.0.0.1:18080/parseObject"
echo ""
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# Suppress _JAVA_OPTIONS noise and limit heap for low-memory VMs
unset _JAVA_OPTIONS

exec java \
  -Xms64m -Xmx256m \
  -XX:MaxMetaspaceSize=128m \
  -XX:+UseSerialGC \
  -jar "$SCRIPT_DIR/target/fastjson-rce-lab.jar" \
  --server.port=18080
