#!/bin/bash
# Smoke tests for the box image on this machine's architecture: image/smoke.sh <image>. Needs Docker and the internet.
# CI runs it on amd64 and arm64 before pushing. Boxes start as the plugin starts them, and commands run in a login
# bash, as in a tmux terminal.
set -u
image=$1
failed=0
boxes=()
trap 'docker rm -f "${boxes[@]}" >/dev/null 2>&1' EXIT

# start <name> [docker run options]: starts a box with the options the plugin uses.
start() {
  boxes+=("$1")
  docker run -d --name "$1" --init --shm-size=1g --pids-limit=4096 --security-opt no-new-privileges "${@:2}" "$image" >/dev/null
}

# check <what> <box> <command>: passes when the command exits 0.
check() {
  local out
  if out=$(docker exec "$2" bash -lic "$3" 2>&1); then
    echo "ok   $1"
  else
    echo "FAIL $1"
    grep -v 'terminal process group\|no job control' <<<"$out" | tail -5 | sed 's/^/     /'
    failed=1
  fi
}

# stops <what> <box> <seconds>: passes when the watchdog stops the box, cleanly, within the time.
stops() {
  local waited
  for ((waited = 0; waited < $3; waited++)); do
    [ "$(docker inspect -f '{{.State.Running}} {{.State.ExitCode}}' "$2")" = "false 0" ] && { echo "ok   $1"; return; }
    sleep 1
  done
  echo "FAIL $1: still running after $3 s"
  failed=1
}

box=smoke-$$
start $box
echo "Built-in tools"
check nmap $box 'nmap --version'
check curl $box 'curl --version'
check ssh $box 'ssh -V'
check ffuf $box 'ffuf -V'
check netcat $box 'nc -h 2>&1 | grep -q "connect to somewhere"'
check john $box 'john --list=build-info'
check searchsploit $box 'searchsploit vsftpd 2.3.4 | grep -q vsftpd'
check "impacket, by its script name, even behind another command" $box 'timeout 30 secretsdump.py -h | grep -q usage'
check "Python libraries" $box 'python3 -c "import scapy.all, impacket, requests, urllib3, ldap3, paramiko, cryptography, Crypto, pypsrp, bs4, PIL, pyasn1, requests_kerberos"'
check "SecLists, rockyou and dirb's list" $box 'test -s /usr/share/seclists/Discovery/Web-Content/common.txt && test -s /usr/share/wordlists/rockyou.txt && test -s /usr/share/wordlists/dirb/common.txt'
check tmux $box 'tmux new -d -s smoke && tmux kill-server'
check "VPN clients" $box 'openvpn --version | grep -q "^OpenVPN" && wg --version && wireguard-go --version'
check "headless Chromium" $box 'cd /tmp && playwright-cli open "data:text/html,<title>smoke-title</title>" && playwright-cli eval "document.title" | grep -q smoke-title && playwright-cli close'

echo "Auto-install"
check "from Kali" $box 'whois --version'
check "from Kali, a command made as its package installs" $box 'telnet --version'
check "from a pinned recipe" $box 'git-dumper --help'
check "downloaded packages kept" $box 'compgen -G "/var/cache/apt/archives/whois_*.deb"'

echo "Watchdog"
docker exec $box bash -c 'echo "10.9.9.9 smoke.test" >>/etc/hosts'
docker restart $box >/dev/null
check "hosts entries kept across a restart" $box '[ "$(grep -c smoke.test /etc/hosts)" = 1 ]'
start idle-$$ -e OPENSPLOIT_IDLE=2
start busy-$$ -e OPENSPLOIT_IDLE=2 -e OPENSPLOIT_LONGEST=12
docker exec busy-$$ tmux new -d
docker exec busy-$$ tmux send-keys 'sleep 600 &' Enter # a job in the background still counts
stops "stops when idle" idle-$$ 10
sleep 2
check "a running terminal keeps it up" busy-$$ true
stops "stops after the longest wait, even so" busy-$$ 15

exit $failed
