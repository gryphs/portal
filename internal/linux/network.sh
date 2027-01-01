# portal:network
# All arguments below are fixed. Keep failures and truncation local to a
# section, including on shells without pipefail. Only the producer can append
# the completion trailer. No sudo, temporary files or network probes.
command -v awk >/dev/null && command -v head >/dev/null || exit 127
section() {
  limit=$1
  shift
  ( "$@" 2>/dev/null; printf '\n#exit %s\n' "$?" ) | head -c "$limit"
  printf '\000'
}
produce() {
  "$@" 2>/dev/null
  printf '\n#exit %s\n' "$?"
}
# Only enter the network namespace. The binaries, PID view and /proc still
# belong to the SSH host. The representative PID comes from lsns.
in_net() {
  if [ -n "$target" ]; then nsenter -t "$target" -n -- "$@"; else "$@"; fi
}
addresses() {
  produce in_net ip -o addr show up | awk '
    $3=="inet" || $3=="inet6" {sub(/@.*/, "", $2); print "A", $2, $4}
    END {if ($0!="#exit 0") exit 1}'
}
routes() {
  for family in 4 6; do
    if read -r enabled < "/proc/sys/net/ipv$family/conf/all/forwarding"; then
      printf 'forward %s %s\n' "$family" "$enabled"
    fi
  done
  for family in -4 -6; do
    produce ip "$family" -o route show table main | awk -v family="$family" '
      NF && $1!="#exit" {print family, $0}
      END {if ($0!="#exit 0") exit 10}' || return 10
  done
}
# Last resort on minimal hosts. procfs prints native-endian 32-bit words.
proc_sockets() {
  endian=$(printf '\001\000' | od -An -tu2 | awk '{print $1}')
  case "$endian" in 1|256) ;; *) return 127;; esac
  files=0
  for proto in tcp udp; do
    for suffix in "" 6; do
      file="/proc/${target:-self}/net/$proto$suffix"
      [ -r "$file" ] || continue
      files=$((files+1))
      awk -v proto="$proto" -v order="$endian" '
        (proto=="tcp" && $4=="0A") || (proto=="udp" && $4=="07") {print "K",proto,$2,order}
      ' "$file" || return 10
    done
  done
  [ "$files" -gt 0 ] || return 127
  return 10
}
# Parse only listening sockets. Read comm and starttime from the same stat
# record. Process names, even with spaces or parentheses, are never commands.
sockets() {
  status=0
  mode=ss
  if ! command -v ss >/dev/null; then
    command -v netstat >/dev/null || { proc_sockets; return; }
    mode=netstat
  fi
  for family in 4 6; do
    if [ "$mode" = ss ]; then
      produce in_net ss -H -lntupe "-$family"
    else
      produce in_net netstat -lntup "-$family"
    fi | awk -v family="$family" -v mode="$mode" '
      function owner(pid, path,raw,line,fields,name) {
        if (pid !~ /^[1-9][0-9]*$/ || length(pid)>10 || ++owners>16384) return
        path="/proc/" pid "/stat"
        raw=""
        while ((getline line < path)>0) raw=raw line
        close(path)
        if (index(raw,pid " (")!=1) {print "P",pid,"-","-";return}
        name=raw
        sub(/\) [A-Za-z] [-0-9 ]+$/,"",name)
        sub(/^[0-9]+ \(/,"",name)
        gsub(/[[:cntrl:]]/,"?",name)
        if (!sub(/^.*\) /,"",raw) || split(raw,fields," ")<20) return
        print "P",pid,fields[20],substr(name,1,64)
      }
      mode=="ss" && (($1=="tcp" && $2=="LISTEN") || ($1=="udp" && $2=="UNCONN")) {
        v6=($0~/ v6only:0( |$)/ ? "dual" : ($0~/ v6only:1( |$)/ ? "only" : "-"))
        print "L",family,$1,$5,$3,$4,v6
        while (match($0,/,pid=[0-9]+,fd=/)) {
          owner(substr($0,RSTART+5,RLENGTH-9))
          $0=substr($0,RSTART+RLENGTH)
        }
      }
      mode=="netstat" && ($1~/^tcp6?$/ && $6=="LISTEN" || $1~/^udp6?$/ && $5~/:\*$/) {
        print "L",family,substr($1,1,3),$4,$2,$3,"-"
        split($NF,p,"/"); owner(p[1])
      }
      END {if ($0!="#exit 0" || owners>16384) exit 10}' || status=10
  done
  return "$status"
}
tcp_flows() {
  command -v ss >/dev/null || return 127
  # Pair only host sockets that survive both samples with the same kernel
  # cookie and tuple. Never estimate a rate from changing connection totals.
  {
    if [ -z "$target" ]; then
      printf 'begin %s\n' "$(awk '{print $1}' /proc/uptime)"
      produce ss -H -O -ntei state established
      sleep 0.35
    fi
    printf 'now %s\n' "$(awk '{print $1}' /proc/uptime)"
    produce in_net ss -H -O -ntei state established
  } | awk '
    $1=="begin" {first=1; start=$2; next}
    $1=="now" {first=0; if (start>0 && ok) elapsed=$2-start; next}
    $1=="#exit" {ok=($2==0); next}
    NF>=4 && $1~/^[0-9]+$/ {
      rx=tx="-"; sk=""
      for (i=5;i<=NF;i++) {
        if ($i~/^bytes_received:[0-9]+$/) rx=substr($i,16)
        if ($i~/^bytes_sent:[0-9]+$/) tx=substr($i,12)
        if ($i~/^sk:[0-9a-fA-F]+$/) sk=$i
      }
      key=$3 SUBSEP $4 SUBSEP sk
      if (first) {
        if (sk!="" && ++n<=16384) {beforeRx[key]=rx; beforeTx[key]=tx}
        next
      }
      down=up="-"
      if (elapsed>=0.2 && (key in beforeRx)) {
        if (beforeRx[key]!="-" && rx!="-" && rx+0>=beforeRx[key]+0) down=sprintf("%.0f",(rx-beforeRx[key])/elapsed)
        if (beforeTx[key]!="-" && tx!="-" && tx+0>=beforeTx[key]+0) up=sprintf("%.0f",(tx-beforeTx[key])/elapsed)
      }
      print "T",$3,$4,rx,tx,down,up
    }
    END {if ($0!="#exit 0") exit 1}'
}
udp_flows() {
  command -v conntrack >/dev/null || return 127
  produce conntrack -L -p udp | awk '
    $1=="udp" {
      src=dst=port=""; rx=tx="-"; reply=0
      for (i=1;i<=NF;i++) {
        split($i,f,"=")
        if (f[1]=="src") {if (src!="") reply=1; else src=f[2]}
        if (!reply && f[1]=="dst") dst=f[2]
        if (!reply && f[1]=="dport") port=f[2]
        if (f[1]=="bytes") {if (reply) tx=f[2]; else rx=f[2]}
      }
      if (src && dst && port) print "U",dst,port,src,rx,tx
    }
    END {if ($0!="#exit 0") exit 77}'
}
namespaces() {
  command -v lsns >/dev/null && command -v nsenter >/dev/null || return 127
  here=$(stat -Lc %i /proc/self/ns/net) || return 1
  list=$(lsns -n -r -t net -o NS,PID) || return 77
  count=0
  partial=0
  while read -r ns pid; do
    case "$ns:$pid" in *[!0-9:]*|:*) continue;; esac
    [ "$ns" != "$here" ] && [ -n "$pid" ] || continue
    count=$((count+1))
    [ "$count" -le 24 ] || return 10
    [ "$(stat -Lc %i "/proc/$pid/ns/net")" = "$ns" ] || { partial=10; continue; }
    target=$pid
    printf 'N %s\n' "$ns"
    addresses || partial=10
    sockets || partial=10
    tcp_flows || partial=10
    if command -v nft >/dev/null; then
      produce in_net nft -j -n list ruleset | awk '
        !/^#exit / && length(data)<49152 {data=data $0}
        END {if ($0=="#exit 0" && length(data)<49152) print "F",data}'
    fi
  done <<LIST
$list
LIST
  return "$partial"
}
zones() {
  command -v firewall-cmd >/dev/null || return 127
  firewall-cmd --state >/dev/null || return 1
  firewall-cmd --get-default-zone && firewall-cmd --list-all-zones
}
target=
section 128 cat /proc/sys/kernel/random/boot_id
section 1048576 sockets
section 65536 addresses
section 131072 routes
section 1048576 tcp_flows
section 524288 udp_flows
section 1048576 namespaces
section 2097152 nft -j -n list ruleset
section 786432 iptables-save
section 524288 ip6tables-save
section 131072 ufw status verbose
section 131072 zones
section 262144 ipset save
printf end
