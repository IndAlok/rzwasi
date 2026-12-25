hosts() {
  local i
  for ((i = 1; i <= 900; i++)); do
    # shellcheck disable=SC2059
    printf 'url = https://server.test/health\ninterface = "host!%s"\nresolve = "server.test:443:[::1]"\ninsecure\noutput = /dev/null\nwrite-out = "%%{http_code}\\n"\nnext\n' "$(printf "$1" "$i")"
  done | sed '$d' | curl --silent --parallel --parallel-max 60 --config - | sort | uniq -c | tr -s ' \n' ' '
}
