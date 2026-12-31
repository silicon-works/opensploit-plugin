# syntax=docker/dockerfile:1
# The box: Kali with the tools most engagements use, auto-install for the rest, and the watchdog as its main process.
# The plugin runs it with --init. CI builds it: see .github/workflows/image.yml.

# Which Kali package gives each command, for auto-install, read from the snapshot the box installs from. When
# several packages give one command, the package named after it wins. apt-file pads each line with spaces. The index
# misses commands a package makes as it installs (msfconsole, java, vim), and picks the wrong package for a few;
# commands.extra names those, and wins.
FROM kalilinux/kali-last-release AS commands
COPY commands.extra /
RUN apt-get update && apt-get install -y --no-install-recommends apt-file && apt-file update \
 && apt-file search --regexp '^/(usr/)?s?bin/[^/]+$' \
  | awk -F': |/' '{ sub(/[[:space:]]+$/, ""); if (!($NF in pkg) || $NF == $1) pkg[$NF] = $1 } END { for (c in pkg) print c "\t" pkg[c] }' \
  | sort -s -u -k1,1 /commands.extra - > /commands && rm -rf /var/lib/apt/lists/*

FROM kalilinux/kali-last-release
ENV DEBIAN_FRONTEND=noninteractive \
    PIP_BREAK_SYSTEM_PACKAGES=1 \
    PIP_ROOT_USER_ACTION=ignore \
    PLAYWRIGHT_MCP_BROWSER=chromium \
    PLAYWRIGHT_MCP_EXECUTABLE_PATH=/usr/bin/chromium \
    PLAYWRIGHT_MCP_SANDBOX=false

# Wordlists first: the biggest layer, and the one that changes least. SecLists' own copy of rockyou is a second 53 MB.
RUN apt-get update && apt-get install -y --no-install-recommends seclists wordlists \
 && gunzip /usr/share/wordlists/rockyou.txt.gz && rm /usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt.tar.gz \
 && rm -rf /var/lib/apt/lists/*

COPY apt.conf /etc/apt/apt.conf.d/90opensploit

# The tools used in at least 40% of saved engagements, the Python libraries the model imported most, the browser, the
# VPN clients, ripgrep for the file tools' glob and grep, and the basics scripts expect. Impacket's examples also go in
# by their script names, as guides call them, and run with `python`. Models reach for dirb's wordlist at the path Kali
# links it from, which it only does when dirb is there first. Boxes fetch their own package lists, so none are kept.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates libcap2-bin curl tmux procps iproute2 iptables iputils-ping bind9-dnsutils file unzip git python3-pip python-is-python3 ripgrep \
    nmap ffuf gobuster dirb netcat-traditional john exploitdb openssh-client python3-scapy python3-impacket impacket-scripts \
    python3-requests python3-urllib3 python3-ldap3 python3-paramiko python3-cryptography python3-pycryptodome \
    python3-pypsrp python3-bs4 python3-pil python3-pyasn1 python3-requests-kerberos \
    chromium nodejs \
    openvpn wireguard-tools wireguard-go \
 && ln -s /usr/share/doc/python3-impacket/examples/*.py /usr/local/bin/ \
 && ln -s /usr/share/dirb/wordlists /usr/share/wordlists/dirb && rm -rf /var/lib/apt/lists/*

# Models import pycryptodome as Crypto, a name Debian's package doesn't provide.
RUN echo 'pycryptodome==4.6.0 --hash=sha256:b82b105408dc80872fb5dd2003867e2e3e641d5a014bc655ba27d28fc5adef1b --hash=sha256:3c43c2adbcdde07eaaed06eeef4e9e1efb0e30c88e586a9360958522d0e13ad3' \
  | pip install --no-cache-dir --no-deps --only-binary :all: --require-hashes -r /dev/stdin

# Playwright's own browser download would fail on Kali: the ENV above points it at Kali's Chromium. Debian's npm is
# about 350 packages, so it goes once the CLI is in; auto-install brings it back if the model wants it.
RUN apt-get update && apt-get install -y --no-install-recommends npm \
 && PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm install -g @playwright/cli@0.1.25 && npm cache clean --force \
 && apt-get purge -y --autoremove npm && rm -rf /var/lib/apt/lists/*

COPY --from=commands /commands /etc/opensploit/commands
COPY not-found.bash NOTICE /etc/opensploit/
COPY --chmod=755 watchdog /usr/local/bin/opensploit-watchdog
COPY --chmod=755 resolvconf /usr/sbin/resolvconf
# Kali's image deletes downloaded packages after each install; boxes keep them, in a cache they share. The plugin copies
# the VPN file into /root/.opensploit before the box first starts. .hushlogin drops Kali's banner from every terminal.
RUN rm /etc/apt/apt.conf.d/docker-clean && echo '. /etc/opensploit/not-found.bash' >> /etc/bash.bashrc \
 && mkdir /root/.opensploit && touch /root/.hushlogin
WORKDIR /root/work
ENTRYPOINT ["/usr/local/bin/opensploit-watchdog"]
LABEL org.opencontainers.image.source=https://github.com/silicon-works/opensploit-plugin \
      org.opencontainers.image.description="The Kali box OpenSploit runs engagements in"
