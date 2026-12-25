#!/bin/bash
# who counts as one visitor of the web server: the addresses of a network of ipv6 in every spelling.
set -Eeuo pipefail
which nginx > /dev/null || { apt-get update -q; apt-get install -q -y nginx; }
nginx -v
systemctl stop nginx 2>/dev/null || true
. ./hosts.sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=server.test -keyout /tmp/key.pem -out /tmp/cert.pem 2>/dev/null
ip -6 addr show dev lo | grep -q ::1 || { sysctl -w net.ipv6.conf.lo.disable_ipv6=0; ip -6 addr add ::1/128 dev lo || true; }
ip -6 route add local 2001:db8::/32 dev lo
bad=0
for one in before new; do
  sed -e 's|@NAME@|server.test|; s|@CERTIFICATE@|/tmp/cert.pem|; s|@KEY@|/tmp/key.pem|' $one.conf > /tmp/$one.conf
  nginx -t -q -c /tmp/$one.conf
  nginx -c /tmp/$one.conf
  sleep 1
  for form in 2001:db8:5:6:1:2:3:%x 2001:db8:5:0:1:2:3:%x 2001:db8:5::%x 2001:db8:0:0:1:2:3:%x 2001:db8:7:%x:1:2:3:4; do
    got=$(hosts "$form")
    echo "$one $form:$got"
    [ $one = before ] || case $form in
      *7:%x*) [[ $got != *' 429 '* ]] || { echo "wrong: different networks count as one"; bad=1; } ;;
      *) [[ $got == *' 429 '* ]] || { echo "wrong: one network counts as many"; bad=1; } ;;
    esac
    sleep 6
  done
  nginx -c /tmp/$one.conf -s quit; sleep 2; pkill nginx || true
done
exit $bad
