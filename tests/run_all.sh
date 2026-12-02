#!/bin/bash
# Run the whole test suite. Run:  bash tests/run_all.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
rc=0

echo "###### 1/5  static checks ######"
bash "$HERE/test_syntax.sh"       || rc=1
echo
echo "###### 2/5  firewall logic ######"
bash "$HERE/test_firewall.sh"     || rc=1
echo
echo "###### 3/5  boot/apply entrypoint ######"
bash "$HERE/test_setup.sh"        || rc=1
echo
echo "###### 4/5  healthcheck watchdog ######"
bash "$HERE/test_healthcheck.sh"  || rc=1
echo
echo "###### 5/5  webadmin tests (unit + http) ######"
( cd "$HERE" && python3 -m unittest -v test_webadmin test_webadmin_http ) || rc=1

echo
[ "$rc" -eq 0 ] && echo "==== ALL SUITES PASSED ====" || echo "==== SOME SUITES FAILED ===="
exit "$rc"
