# Auto-install. Bash calls command_not_found_handle for a command it can't find. Only interactive shells read this
# file, so it never runs in sh or in scripts. A renamed tool runs under its new name; a missing one is installed from
# Kali, or from a pinned recipe for tools Kali lacks, then runs.

command_not_found_handle() {
  local name=$1
  shift
  case $name in
  # Old names for a renamed tool.
  crackmapexec | cme) name=nxc ;;
  esac
  if ! type -P "$name" >/dev/null; then
    # One install at a time: terminals and sub-agents share the box's package manager, and one that waited finds the
    # tool installed. Boxes share the downloaded packages, whose lock apt won't wait for, so they take turns too, by a
    # lock on that lock's file, which apt's own doesn't meet. Installs never read stdin: it belongs to the command, as
    # in `cat users | kerbrute ...`.
    { flock 9 && { type -P "$name" >/dev/null || _opensploit_recipe "$name" || _opensploit_kali "$name"; }; } \
      9>>/var/cache/apt/archives/lock </dev/null
    if ! type -P "$name" >/dev/null; then
      echo "bash: $name: command not found" >&2
      return 127
    fi
  fi
  "$name" "$@"
}

_opensploit_kali() {
  local package
  package=$(awk -F'\t' -v c="$1" '$1 == c { print $2; exit }' /etc/opensploit/commands)
  [ -n "$package" ] || return 1
  echo "opensploit: installing $1 from Kali's $package package" >&2
  # The box has no package lists until its first install, and Kali's snapshot moves on while a box lives. An install
  # stopped partway, as by Ctrl-C, leaves dpkg to finish. dpkg prints hundreds of lines the model would read, so they
  # only show when the install fails.
  {
    apt-get install -y -qq "$package" ||
      { dpkg --configure -a; apt-get update -qq && apt-get install -y -qq "$package"; }
  } &>/tmp/opensploit-install.log || { tail -20 /tmp/opensploit-install.log >&2; return 1; }
}

# Tools Kali lacks, from the old OpenSploit tool images, each pinned by version and checksum. A Python tool's own
# dependencies come from PyPI unpinned.
_opensploit_recipe() {
  local arch sum
  arch=$(dpkg --print-architecture) # the image is built for amd64 and arm64
  case $1:$arch in
  kerbrute:amd64)
    _opensploit_get https://github.com/ropnop/kerbrute/releases/download/v1.0.3/kerbrute_linux_amd64 \
      710a9d2653c8bd3689e451778dab9daec0de4c4c75f900788ccf23ef254b122a /usr/local/bin/kerbrute &&
      chmod 755 /usr/local/bin/kerbrute ;;
  cloudfox:*)
    sum=3cdc5a1a94ff14eb8df04d3dc8f9eca7db232a1315ceb8a7de26e4cb13e32fd5
    [ "$arch" = arm64 ] && sum=fcebd90329a8bb2f61c00cfb131572a44483251da532f1363a0ceb56541cd4ca
    _opensploit_get "https://github.com/BishopFox/cloudfox/releases/download/v2.0.5/cloudfox-linux-$arch.zip" $sum /tmp/cloudfox.zip &&
      unzip -joq /tmp/cloudfox.zip cloudfox/cloudfox -d /usr/local/bin && rm /tmp/cloudfox.zip ;;
  git-dumper:*) _opensploit_pip git-dumper==1.0.9 a477cd2ece7897e81c607f86eff42750ec82d11050905455dacbb54c2a82191d ;;
  vol:*) _opensploit_pip volatility3==2.28.2 0461d6dd71b9ddbaf70c96e079c06efdf174ac65383b3dcf10dd165181fbd3c3 ;;
  *) return 1 ;;
  esac
}

# Downloads $1 to $3, keeping it only if its SHA-256 is $2.
_opensploit_get() {
  echo "opensploit: installing $(basename "$3") from $1" >&2
  curl -fsSL "$1" -o "$3" && echo "$2  $3" | sha256sum -c --quiet >&2 || { rm -f "$3"; return 1; }
}

# Installs the Python package $1, checking its file's SHA-256 is $2, then its dependencies.
_opensploit_pip() {
  echo "opensploit: installing $1 from PyPI" >&2
  pip install -q --no-deps --require-hashes -r <(echo "$1 --hash=sha256:$2") >&2 && pip install -q "$1" >&2
}
