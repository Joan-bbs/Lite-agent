#!/usr/bin/env bash
# Enable the built-in updater on existing Joan-bbs/Lite-agent Linux services.
set -Eeuo pipefail
umask 077
export LC_ALL=C
die() { echo "失败：$*" >&2; exit 1; }
[[ $EUID == 0 ]] || die '请使用 root 执行'
[[ ! -e /.lite-agent-container ]] || die '容器跳过二进制自更新，请更新容器镜像'
name=${1:-lite-agent}
name=${name%.service}
[[ $name =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.@-]*$ ]] || die '服务名不合法'
flag=--disable-auto-update=false
unit=$name.service
if [[ -d /run/systemd/system ]]; then
  mode=systemd
  show() { systemctl show "$unit" -p "$1" --value; }
  file=$(show FragmentPath)
  [[ $file == "/etc/systemd/system/$unit" ]] || die '未找到标准 systemd 服务，请核对服务名'
  [[ $(show Restart) == always || $(show Restart) == on-failure ]] || die '服务未配置退出后重启，无法安全应用自更新'
  systemctl is-active --quiet "$unit" || die '服务未运行'
  key=ExecStart=
elif command -v rc-service >/dev/null 2>&1; then
  mode=openrc
  file=/etc/init.d/$name
  rc-service "$name" status >/dev/null 2>&1 || die 'OpenRC 服务未运行'
  key='command_args="'
else
  die '仅支持标准 systemd 或 OpenRC 安装'
fi
[[ -f $file && ! -L $file && $(stat -c %u "$file") == 0 ]] || die '不是 root 管理的标准服务文件'
[[ $(grep -c "^$key" "$file") == 1 ]] || die '不支持多个启动命令或非标准服务文件'
line=$(grep "^$key" "$file")
if [[ $mode == systemd ]]; then
  exe=${line#ExecStart=}
  exe=${exe%% *}
  args=${line#ExecStart=}
  suffix=
else
  exe=$(sed -n 's/^command="\(.*\)"$/\1/p' "$file")
  [[ $line == *'"' ]] || die '非标准 OpenRC 命令'
  args=${line#command_args=\"}
  args=${args%\"}
  suffix='"'
fi
[[ $exe == /*/Lite-agent && -f $exe && -x $exe ]] || die '未找到 Lite-agent 二进制程序'
grep -aFq 'Joan-bbs/Lite-agent' "$exe" || die '无法确认 Joan-bbs 更新源，未改动'
[[ $args != *'\' && " $args " != *' -- '* && $args != *$'\r'* ]] || die '存在换行或参数终止符，未改动'
running() {
  local pid f
  if [[ $mode == systemd ]]; then
    systemctl is-active --quiet "$unit" || return 1
    pid=$(show MainPID) || return 1
    [[ $pid =~ ^[1-9][0-9]*$ ]] || return 1
  else
    rc-service "$name" status >/dev/null 2>&1 || return 1
    pid=
    for f in /proc/[0-9]*/exe; do
      [[ $(readlink "$f" 2>/dev/null) == "$exe" ]] || continue
      [[ -z $pid ]] || return 1
      pid=${f#/proc/}; pid=${pid%/exe}
    done
    [[ -n $pid ]] || return 1
  fi
  [[ $(readlink "/proc/$pid/exe") == "$(readlink -f "$exe")" ]] || return 1
  [[ $1 == before ]] && return 0
  local arg last=
  while IFS= read -r -d '' arg; do
    case $arg in --disable-auto-update|--disable-auto-update=*) last=$arg ;; esac
  done < "/proc/$pid/cmdline"
  [[ $last == "$flag" ]]
}
running before || die '服务进程与启动程序不匹配'
if [[ " $args" == *" $flag" ]] && running after; then
  echo '已开启自动更新，无需重启'
  exit 0
fi
restart() {
  if [[ $mode == systemd ]]; then
    systemctl daemon-reload && systemctl restart "$unit"
  else
    rc-service "$name" restart
  fi
}
backup=$(mktemp -d /root/lite-agent-update.XXXXXXXX)
cp -p "$file" "$backup/original"
echo "原服务文件备份在 $backup/original"
tmp=$(mktemp "$file.XXXXXXXX")
changed=0
finish() {
  local status=$?
  trap - EXIT INT TERM HUP
  set +e
  rm -f "$tmp"
  if (( changed )); then
    echo '正在还原服务启动配置，已下载的程序版本不会回退' >&2
    if cp -p "$backup/original" "$file" && restart && running before; then
      echo '原启动配置已恢复' >&2
    else
      echo "恢复未确认，请检查 $unit 和 $backup/original" >&2
    fi
  fi
  exit "$status"
}
trap finish EXIT
trap 'exit 1' INT TERM HUP
# Cobra applies the last explicit flag after reading JSON and environment.
# Keep the original line intact, including quoting, credentials and limits.
if [[ " $args" != *" $flag" ]]; then
  cp -p "$file" "$tmp"
  while IFS= read -r row || [[ -n $row ]]; do
    if [[ $row == "$line" ]]; then
      printf '%s%s %s%s\n' "$key" "$args" "$flag" "$suffix"
    else
      printf '%s\n' "$row"
    fi
  done < "$file" > "$tmp"
  if [[ $mode == openrc ]]; then sh -n "$tmp" 2>/dev/null || die 'OpenRC 配置语法错误'; fi
  cmp -s "$file" "$backup/original" || die '服务文件被其他程序修改，已停止'
  changed=1
  mv -f "$tmp" "$file"
fi
restart || die '服务重启失败'
stable=0
for ((i=0; i<30; i++)); do
  sleep 1
  if running after; then
    stable=$((stable+1))
    if (( stable >= 5 )); then
      changed=0
      echo "已开启 $name 自动更新并验证运行参数。当前版本检查及下载结果请查看服务日志。"
      exit 0
    fi
  else
    stable=0
  fi
done
die '未能确认自动更新参数和服务状态'
