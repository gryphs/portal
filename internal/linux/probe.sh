# portal:posture
# Every section is independent. A producer's final exit code must reach
# the filter even in a POSIX shell without pipefail. Never send raw log
# messages, command arguments, account records or scheduled commands.
produce() {
  "$@"
  printf '\n#exit %s\n' "$?"
}
section() {
  printf '%s\000' "$1"
  ( "$1" ) 2>/dev/null
  printf '\000%s\000' "$?"
}

login_filter() {
  awk -v source="$1" -v cut="${2:-0}" '
    /^#exit / || !NF {next}
    {
      if (++n>1001 || length($0)>8192) {partial=1; next}
      if ($1 ~ /^[A-Z][a-z][a-z]$/) {stamp=$1 "-" $2 "-" $3; tag=5}
      else {stamp=$1; tag=($2 ~ /^sshd(-session)?(\[[0-9]+\])?:$/ ? 2 : 3)}
      valid=length(stamp)<=40 && stamp ~ /^([A-Z][a-z][a-z]-[0-9][0-9]?-[0-9:]+|[0-9]+\.[0-9]+|[0-9-]+T[0-9.:Z+-]+)$/
      if (n==1 && valid) first=stamp
      if ($tag !~ /^sshd(-session)?(\[[0-9]+\])?:$/) next
      seen++
      i=tag+1
      if ($i!="Accepted" && $i!="Failed") next
      # Discard attempted usernames, including arbitrary invalid-user text.
      user="-"
      if ($i=="Accepted" && $(i+3) ~ /^[a-zA-Z0-9_.@-]+$/ && length($(i+3))<=64) user=$(i+3)
      method=$(i+1)
      if (method !~ /^(password|publickey|keyboard-interactive(\/pam)?|hostbased|none|gssapi-with-mic)$/) method="other"
      if ($(i+2)!="for" || !valid) {partial=1; next}
      # Match from the end so a name containing "from" cannot supply an IP.
      for (j=NF-3; j>=i+4; j--) if ($j=="from" && $(j+2)=="port" && $(j+3) ~ /^[0-9]+$/) break
      if (j<i+4 || length($(j+1))>45 || $(j+1) !~ /^[0-9a-fA-F.:]+$/) {partial=1; next}
      print stamp, $i, method, user, $(j+1)
    }
    END {
      if ($0!="#exit 0") exit 1
      if (!seen) exit 3
      if (source=="file" && (n>=1000 || cut)) {
        if (first!="" && n>=1000) print "@first", first
        else partial=1
      } else if (n>1000) partial=1
      if (partial) exit 10
    }'
}
logins() {
  command -v awk >/dev/null || return 127
  date '+%s %z' || return 1
  status=127
  if command -v journalctl >/dev/null; then
    # Buffer only compact, bounded events so a failed journal read can
    # fall back to one file without counting anything twice.
    events=$(produce journalctl -q --no-pager --no-hostname -o short-unix --since '15 minutes ago' -n 1001 -t sshd -t sshd-session | login_filter journal)
    status=$?
    if [ "$status" = 0 ] || [ "$status" = 10 ]; then
      printf 'journal\n%s\n' "$events"
      return "$status"
    fi
  fi
  cd -P /var/log && [ "$PWD" = /var/log ] || return 77
  for file in auth.log secure; do
    [ ! -L "$file" ] || return 77
    [ -f "$file" ] || continue
    [ -r "$file" ] || return 77
    size=$(stat -c %s -- "$file") || return 1
    cut=0
    [ "$size" -lt 2097152 ] || cut=1
    printf '%s\n' "$file"
    # Cap bytes before splitting into lines (including unterminated input).
    # Two terminators plus the status trailer leave at most 1,001 rows.
    {
      tail -c 2097152 -- "$file"
      printf '\n\n#exit %s\n' "$?"
    } | tail -n 1003 | login_filter file "$cut"
    return $?
  done
  return "$status"
}

policy() {
  command -v sshd >/dev/null || return 127
  produce sshd -T | awk '
    $1 ~ /^(permitrootlogin|passwordauthentication|permitemptypasswords)$/ {print $1, $2}
    END {if ($0!="#exit 0") exit 77}'
}

units() {
  command -v systemctl >/dev/null || return 127
  # Only classify executable locations on the node. Never request
  # ExecStart, Environment or process arguments.
  {
    produce ps -eo pid=,exe=
    produce systemctl --no-pager --no-ask-password --all show -p Id -p ActiveState -p MainPID -p FragmentPath -- '*.service'
  } | awk '
    !services && /^#exit / {services=1; if ($2!=0) partial=1; next}
    !services {
      if ($1 ~ /^[0-9]+$/ && $2 ~ /^\//) {
        if (++processes>32768) {partial=1; next}
        if ($2 ~ /^\/(tmp|var\/tmp|dev\/shm)\//) suspect[$1]="temporary"
        else if (tolower($2) ~ /\/(xmrig|cpuminer|minerd|kdevtmpfsi|kinsing)$/) suspect[$1]="miner"
        else suspect[$1]="normal"
      }
      next
    }
    /^Id=/ {name=substr($0,4); next}
    /^ActiveState=/ {state=substr($0,13); next}
    /^MainPID=/ {pid=substr($0,9); next}
    /^FragmentPath=/ {path=substr($0,14); next}
    !NF && name!="" {
      reason="normal"
      if (path ~ /^\/(tmp|var\/tmp|dev\/shm)\//) reason="fragment"
      else if (pid>0 && suspect[pid]!="") reason=suspect[pid]
      else if (state=="active" && pid>0) partial=1
      if (++count<=2048 && length(name)<=255 && name ~ /^[a-zA-Z0-9_@.:-]+\.service$/ && state ~ /^[a-z-]+$/ && pid ~ /^[0-9]+$/)
        print name, state, pid, reason
      else partial=1
      name=state=pid=path=""
    }
    END {if ($0!="#exit 0" || !count) exit 1; if (partial) exit 10}'
}

enabled() {
  command -v systemctl >/dev/null || return 127
  produce systemctl --no-pager --no-ask-password --no-legend --full --plain --type=service,timer list-unit-files | awk '
    /^#exit / || !NF {next}
    {if (NF<2 || $1 !~ /\.(service|timer)$/) {partial=1; next}; seen++}
    $2=="enabled" || $2=="enabled-runtime" {
      if (++n<=2048 && length($1)<=255 && $1 ~ /^[a-zA-Z0-9_@.:-]+$/) print $1
      else partial=1
    }
    END {if ($0!="#exit 0" || !seen) exit 1; if (partial) exit 10}'
}

threads() {
  command -v ps >/dev/null && command -v awk >/dev/null && command -v getconf >/dev/null || return 127
  IFS= read -r boot < /proc/sys/kernel/random/boot_id || return 77
  IFS= read -r up < /proc/uptime || return 77
  hz=$(getconf CLK_TCK) || return 1
  printf '%s %s %s\n' "$boot" "${up%% *}" "$hz"
  # Bounded reads of task stat, not the process-wide stat for a leader.
  # Strip comm through its last ") " (spaces and newlines are legal).
  produce ps -eLo pid=,lwp= | awk '
    /^#exit / || !NF {next}
    NF!=2 || $1 !~ /^[0-9]+$/ || $2 !~ /^[0-9]+$/ {partial=1; next}
    ++n>4096 {partial=1; next}
    {
      path="/proc/" $1 "/task/" $2 "/stat"
      raw=""
      while ((getline part < path)>0) raw=raw part
      close(path)
      if (!raw) next
      if (index(raw, $2 " (")!=1 || !sub(/^.*\) /,"",raw) || split(raw,a," ")<20) {partial=1; next}
      print $1, $2, a[20], a[12], a[13]
      count++
    }
    END {if ($0!="#exit 0" || !count) exit 1; if (partial) exit 10}'
}

startup_files() {
  cd -P /etc && [ "$PWD" = /etc ] || return 77
  [ ! -L cron.d ] || return 77
  count=0
  bytes=0
  status=0
  if [ -d cron.d ] && { [ ! -r cron.d ] || [ ! -x cron.d ]; }; then status=10; fi
  set +f
  for file in crontab rc.local cron.d/*; do
    if [ -L "$file" ]; then status=10; continue; fi
    [ -f "$file" ] || continue
    case "$file" in *[!A-Za-z0-9_./-]*) status=10; continue;; esac
    size=$(stat -c %s -- "$file") || { status=10; continue; }
    if [ ! -r "$file" ] || [ "$size" -gt 262144 ]; then status=10; continue; fi
    bytes=$((bytes+size))
    if [ "$count" -ge 64 ] || [ "$bytes" -gt 1048576 ]; then status=10; break; fi
    awk '
      function report(reason) {
        if (++found<=128) print FILENAME, FNR, reason
        else exit 10
      }
      /^[[:space:]]*(#|$)/ {next}
      /(^|[[:space:];|&])(curl|wget|\/usr\/bin\/(curl|wget))[[:space:]].*\|[[:space:]]*(\/bin\/)?(bash|sh)([[:space:]]|$)/ {report("pipe"); next}
      /(^|[[:space:];|&])\/(tmp|var\/tmp|dev\/shm)\/[^[:space:]]+/ {report("temporary")}
    ' "$file"
    case $? in
      0) ;;
      10) status=10; count=$((count+1)); break;;
      *) status=10; continue;;
    esac
    count=$((count+1))
  done
  [ "$count" -gt 0 ] || { [ "$status" = 0 ] && return 127; return 77; }
  printf 'files %s\n' "$count"
  return "$status"
}

startup() {
  # Apply the limit across files as well as within a single file. Keep the
  # file count and producer status even when a noisy job fills the budget.
  produce startup_files | awk '
    /^#exit / || !NF {next}
    $1=="files" {print; next}
    ++n<=128 {print}
    END {
      if ($0 !~ /^#exit [0-9]+$/) exit 1
      if ($2!=0) exit $2
      if (n>128) exit 10
    }'
}

accounts() {
  cd -P /etc && [ "$PWD" = /etc ] || return 77
  [ -f passwd ] && [ ! -L passwd ] && [ -r passwd ] || return 77
  awk -F: '
    NF!=7 || $1 !~ /^[a-zA-Z0-9_.@-]+[$]?$/ || length($1)>64 || $3 !~ /^[0-9]+$/ {partial=1; next}
    ++n>2048 {partial=1; next}
    {print $1, $3, ($2=="" ? 1 : 0), ($7 ~ /\/(false|nologin|sync|halt|shutdown)$/ ? 0 : 1)}
    END {if (!n) exit 1; if (partial) exit 10}' passwd
}

group_members() {
  cd -P /etc && [ "$PWD" = /etc ] || return 77
  for file in group passwd; do
    [ -f "$file" ] && [ ! -L "$file" ] && [ -r "$file" ] || return 77
  done
  # Include primary GIDs as well as explicitly listed supplementary
  # members. Return only normalized (group, user) pairs for watched groups.
  awk -F: '
    function member(g,u) {
      if (u !~ /^[a-zA-Z0-9_.@-]+[$]?$/ || length(u)>64) {partial=1; return}
      if (seen[g,u]) return
      if (++count>2048) exit 10
      seen[g,u]=1
      print g, u
    }
    FILENAME=="group" {
      if (++ng>4096) exit 10
      if (NF!=4 || $3 !~ /^[0-9]+$/ || $3+0>4294967294) {partial=1; next}
      if ($1 !~ /^(root|sudo|wheel|docker|lxd)$/) next
      if (length($4)>131072) {partial=1; next}
      if (($3 in byid) && byid[$3]!=$1) partial=1
      byid[$3]=$1
      n=split($4,m,",")
      for (i=1;i<=n;i++) member($1,m[i])
      next
    }
    {
      if (++nu>2048) exit 10
      if (NF!=7 || $4 !~ /^[0-9]+$/ || $4+0>4294967294) {partial=1; next}
      if ($4 in byid) member(byid[$4],$1)
    }
    END {if (!ng || !nu) exit 1; if (partial) exit 10}' group passwd
}

permissions() {
  command -v stat >/dev/null || return 127
  cd -P /etc && [ "$PWD" = /etc ] || return 77
  status=0
  for file in passwd group shadow sudoers sudoers.d ssh/sshd_config systemd/system cron.d crontab rc.local; do
    case "$file" in
      */*) parent=${file%/*}
           if [ -L "$parent" ] || { [ -d "$parent" ] && [ ! -x "$parent" ]; }; then status=10; continue; fi;;
    esac
    if [ -L "$file" ]; then status=10; continue; fi
    if [ ! -e "$file" ]; then
      case "$file" in passwd|group|shadow) status=10;; esac
      continue
    fi
    stat -c '%n %u %a' -- "$file" || status=10
  done
  return "$status"
}

listeners() {
  command -v ss >/dev/null || return 127
  produce ss -H -lntu | awk '
    /^#exit / || !NF {next}
    {if (++n<=2048 && NF>=5 && ($1=="tcp" || $1=="udp") && length($5)<=128) print $1, $5; else partial=1}
    END {if ($0!="#exit 0") exit 1; if (partial) exit 10}'
}

section logins
section policy
section units
section enabled
section threads
section startup
section accounts
section group_members
section permissions
section listeners
printf 'end'
