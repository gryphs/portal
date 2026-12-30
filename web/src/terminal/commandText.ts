// An explicit terminal paste may contain tabs and newlines, but control
// sequences and hidden changes to the direction of text are never allowed.
export function unsafePaste(text:string){
  return /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\p{Bidi_Control}\u200b\ufeff]/u.test(text)
}

export function validCommand(text:string){
  return !!text.trim()&&[...text].length<=1024&&!/[^\p{L}\p{M}\p{N}\p{P}\p{S} ]|[\ufffd\u034f\u115f\u1160\u17b4\u17b5\u3164\uffa0]/u.test(text)
}
export type Command = {name:string;group:string;text:string;id:string;revision:number}

export const standard:Command[]=[
  ['系统','系统与内核','uname -a'],
  ['系统','运行时间和负载','uptime'],
  ['系统','时区与时钟','timedatectl --no-pager status'],
  ['系统','内存使用','free -h'],
  ['系统','进程快照','top -b -n 1 | head -n 40'],
  ['存储','当前目录','pwd'],
  ['存储','列出所有文件','ls -lah'],
  ['存储','文件系统','df -hT'],
  ['存储','磁盘与分区','lsblk -o NAME,SIZE,FSTYPE,MOUNTPOINTS'],
  ['服务','异常服务','systemctl --failed --no-pager'],
  ['服务','最近的错误','journalctl -p err -n 50 --no-pager'],
  ['服务','系统日志用量','journalctl --disk-usage --no-pager'],
].map(([group,name,text])=>({name,group,text,id:'',revision:0}))
