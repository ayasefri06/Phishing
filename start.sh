#!/bin/bash
cd /home/claude/phishing_platform
rm -f data/platform.db
python3 common/db.py
setsid python3 auth_service/auth_service.py > /tmp/auth.log 2>&1 < /dev/null &
setsid python3 analysis_service/analysis_service.py > /tmp/analysis.log 2>&1 < /dev/null &
setsid python3 audit_service/audit_service.py > /tmp/audit.log 2>&1 < /dev/null &
sleep 1
setsid python3 api_gateway/api_gateway.py > /tmp/gateway.log 2>&1 < /dev/null &
sleep 2
echo "done"
