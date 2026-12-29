import { expect, test, type Page, type Locator } from '@playwright/test'
import { readFileSync } from 'node:fs'
import { TOTP } from 'otpauth'

interface Node {
  name: string
  port: number
  privateKey: string
  fingerprint: string
}
const state: { admin:string; login:string; ssh:string; nodes:Node[] } =
  JSON.parse(readFileSync(process.env.PORTAL_E2E_STATE!, 'utf8'))
const [edge,api] = state.nodes
const button = (root:Page|Locator, name:string) => root.getByRole('button',{name,exact:true})
const nav = (page:Page,name:string) => button(page.getByRole('navigation'),name).click()

async function login(page:Page) {
  await page.getByPlaceholder('输入平台账号').fill(state.admin)
  await page.getByPlaceholder('输入密码').fill(state.login)
  await button(page,'登录').click()
}

async function provision(page:Page) {
  const d=page.getByRole('dialog')
  await button(page,'添加节点').click()
  await d.getByLabel('节点名称').fill(edge.name)
  await d.getByLabel('分组').fill('生产环境')
  await d.getByLabel('IP 地址或域名').fill('127.0.0.1')
  await d.getByLabel('SSH 端口').fill(String(edge.port))
  await button(d,'获取指纹').click()
  await expect(d.getByText(edge.fingerprint,{exact:true})).toBeVisible()
  await expect(button(d,'下一步')).toBeDisabled()
  await d.getByRole('checkbox').check()
  await button(d,'下一步').click()
  await button(d,'密码').click()
  await d.getByPlaceholder('输入远程用户密码').fill(state.ssh)
  await button(d,'测试连接并保存').click()
  await expect(d).toBeHidden()

  const result = await page.evaluate(async ({nodes,ssh})=>{
    const {csrf}=await (await fetch('/api/session')).json()
    for (const [i,n] of nodes.entries()) {
      if (!i) continue
      const credential=i%2?{mode:'key',privateKey:n.privateKey}:{mode:'password',password:ssh}
      const r=await fetch('/api/hosts',{method:'POST',headers:{'X-Portal-CSRF':csrf,'Content-Type':'application/json'},
        body:JSON.stringify({name:n.name,address:'127.0.0.1',user:'root',port:n.port,group:['生产环境','生产环境','数据库','数据库','预发布','计算节点'][i],tags:[],fingerprint:n.fingerprint,credential})})
      if(!r.ok) return 'create '+r.status
    }
    const raw=await (await fetch('/api/hosts')).text()
    if(raw.includes(ssh)||raw.includes('PRIVATE KEY'))return 'credential disclosure'
    return JSON.parse(raw).length
  },{nodes:state.nodes,ssh:state.ssh})
  expect(result).toBe(state.nodes.length)
  await page.reload()
  await expect(page.getByRole('heading',{name:'集群概览'})).toBeVisible()
}

async function trends(page:Page) {
  const d=page.getByRole('dialog')
  await page.getByRole('combobox',{name:'分组',exact:true}).selectOption({label:'生产环境'})
  await expect(page.locator('.hosts-table tbody tr')).toHaveCount(2)
  await page.getByRole('combobox',{name:'统计周期'}).selectOption('24h')
  await button(page,'放大趋势图').click()
  await expect(d.getByRole('heading',{name:'集群趋势 · 生产环境'})).toBeVisible()
  await button(d,'磁盘').click()
  await expect(d.locator('.trend-summary')).toContainText('最高点时间')
  await d.getByRole('combobox',{name:'统计周期'}).selectOption('7d')
  await expect(d.locator('.trend-summary')).toContainText('根分区')
  const download=page.waitForEvent('download')
  await button(d,'导出 CSV').click()
  const csv=await download
  expect(csv.suggestedFilename()).toBe('portal-metrics-7d.csv')
  expect(readFileSync(await csv.path(),'utf8')).toContain('root_percent')
  await button(d,'关闭').click()
  await button(page,'查看分组').click()
  await expect(page.locator('.hosts-table tbody tr')).toHaveCount(2)
  await expect(page.getByRole('combobox',{name:'分组',exact:true})).toHaveValue('g:生产环境')
}

async function terminal(page:Page) {
  await button(page,'连接 '+edge.name).click()
  const pane = page.locator('.term-pane:visible')
  const rows = (n:number) => pane.nth(n).locator('.xterm-rows')
  const terminalInput = (n:number) => pane.nth(n).locator('.xterm-helper-textarea')
  await expect(rows(0)).toContainText('fixture$')
  await expect(terminalInput(0)).toBeFocused()
  await page.keyboard.type('edge-only')
  await page.keyboard.insertText('中文')
  await expect(rows(0)).toContainText('edge-only中文')
  await button(page,'向右分屏').click()
  const d=page.getByRole('dialog')
  await d.getByText(api.name,{exact:true}).click()
  await expect(pane).toHaveCount(2)
  await expect(rows(1)).toContainText('fixture$')
  await expect(terminalInput(1)).toBeFocused()
  await page.keyboard.type('api-only')
  await expect(rows(1)).toContainText('api-only')
  await expect(rows(0)).not.toContainText('api-only')
  const first=await pane.first().boundingBox(), second=await pane.last().boundingBox()
  expect(first!.height).toBeGreaterThan(200)
  expect(first!.width).toBeGreaterThan(230)
  expect(second!.x).toBeGreaterThan(first!.x+first!.width-1)
  const divider=page.locator('.dock-divider')
  const box=await divider.boundingBox()
  await page.mouse.move(box!.x+box!.width/2,box!.y+box!.height/2)
  await page.mouse.down()
  await page.mouse.move(box!.x+70,box!.y+box!.height/2,{steps:8})
  await page.mouse.up()
  await expect.poll(async()=> (await pane.first().boundingBox())!.width).toBeGreaterThan(first!.width+40)
  await page.keyboard.press('Alt+1')
  await expect(terminalInput(0)).toBeFocused()
  await page.keyboard.press('Control+Shift+f')
  const search=page.getByPlaceholder('搜索终端输出')
  await search.fill('edge-only')
  await search.press('Escape')
  await expect(terminalInput(0)).toBeFocused()
  await terminalInput(0).evaluate(input=>{
    const clipboardData=new DataTransfer()
    clipboardData.setData('text/plain','line_1\nline_2')
    input.dispatchEvent(new ClipboardEvent('paste',{clipboardData,bubbles:true,cancelable:true}))
  })
  await expect(d.getByLabel('待粘贴内容')).toHaveValue('line_1\nline_2')
  await button(d,'取消').click()
  await expect(rows(0)).not.toContainText('line_1')
  await button(pane.nth(0),'常用命令').click()
  await button(d,'新建命令').click()
  await d.getByLabel('名称',{exact:true}).fill('检查主目录')
  await d.getByLabel('分组（可选）').fill('巡检')
  await d.getByLabel('命令内容').fill('pwd\nls')
  await expect(button(d,'保存命令')).toBeDisabled()
  await d.getByLabel('命令内容').fill('pwd')
  await button(d,'保存命令').click()
  await button(d,'编辑 检查主目录').click()
  await d.getByLabel('命令内容').fill('ls -lah')
  await button(d,'保存命令').click()
  await button(d,'预览 检查主目录').click()
  await expect(d.getByLabel('命令内容')).toHaveValue('ls -lah')
  await d.getByLabel('命令内容').fill('unique-text')
  await button(d,'填入终端').click()
  await expect(terminalInput(0)).toBeFocused()
  await expect(rows(0)).toContainText('unique-text')
  await expect(rows(1)).not.toContainText('unique-text')
  await page.keyboard.press('Alt+Shift+s')
  await button(d,'个人').click()
  await expect(d.locator('.command-view')).toContainText('ls -lah')
  await button(d,'删除 检查主目录').click()
  await button(page,'删除').click()
  await expect(page.getByText('暂无个人命令')).toBeVisible()
  await button(d,'关闭').click()
  await nav(page,'集群概览')
  await expect(pane).toHaveCount(0)
  await nav(page,'SSH 工作台')
  await expect(rows(0)).toContainText('edge-only中文')
  await expect(rows(1)).toContainText('api-only')
  await button(page,'专注模式').click()
  await expect(page.locator('.term-pane.front .xterm-helper-textarea')).toBeFocused()
  await page.keyboard.press('Escape')
  await expect(button(page,'退出专注模式')).toBeVisible()
  await button(page,'退出专注模式').click()
  await button(page,'SSH 工作区').click()
  await d.getByLabel('工作区名称').fill('运维双屏')
  await button(d,'保存布局').click()
  await expect(d.getByText('运维双屏',{exact:true})).toBeVisible()
  await button(d,'关闭').last().click()
  await button(page,'关闭 '+api.name).click()
  await button(d,'关闭会话').click()
  await expect(pane).toHaveCount(1)
  await expect(rows(0)).toContainText('edge-only中文')
  await button(page,'关闭 '+edge.name).click()
  await button(d,'关闭会话').click()
  await expect(page.locator('.terminal-welcome')).toBeVisible()
  await button(page,'SSH 工作区').click()
  await button(d,'打开工作区').click()
  await expect(pane).toHaveCount(2)
  await expect(rows(1)).toContainText('fixture$')
  await expect(rows(0)).not.toContainText('edge-only')
  await expect(rows(1)).not.toContainText('api-only')
  await button(page,'SSH 工作区').click()
  await button(d,'删除工作区 运维双屏').click()
  await button(page,'删除工作区').click()
  await expect(page.getByText('还没有工作区')).toBeVisible()
  await button(d,'关闭').last().click()
  await button(page,'切换终端').click()
  await page.getByRole('menuitem',{name:'管理在线终端'}).click()
  const item=d.locator('.live-row').filter({hasText:edge.name})
  await expect(item).toBeVisible()
  await item.getByRole('button',{name:/断开/}).click()
  await button(page,'断开终端').click()
  await expect(item).toHaveCount(0)
  await button(d,'关闭').click()
  await expect(button(page,'重新连接')).toBeVisible()
  await expect(rows(1)).toContainText('fixture$')
}

async function compact(page:Page, selector:string) {
  for(const width of [390,320]) {
    await page.setViewportSize({width,height:844})
    await expect(page.locator(selector+' tbody tr').first()).toBeVisible()
    await expect.poll(()=>page.locator(selector).evaluate(t=>{
      const list=t.parentElement!
      return Math.max(list.scrollWidth-list.clientWidth,document.documentElement.scrollWidth-innerWidth)
    })).toBeLessThanOrEqual(1)
    const cell=page.locator(selector+' tbody tr').first().locator('td:last-child button').last()
    const box=await cell.boundingBox()
    expect(box!.x+box!.width).toBeLessThanOrEqual(width)
  }
  await page.setViewportSize({width:1440,height:940})
}

async function files(page:Page) {
  await nav(page,'文件管理')
  await button(page,'新建文件').click()
  const d=page.getByRole('dialog'),f='portal-ui.json'
  const original='{"title":"测试文本"}\n'
  await d.getByLabel('文件名').fill(f)
  await d.locator('.cm-content').click()
  await page.keyboard.insertText(original)
  await button(d,'创建文件').click()
  await expect(d).toBeHidden()
  await compact(page,'.files-table')
  await page.getByText(f,{exact:true}).click()
  await expect(d.locator('.cm-content')).toContainText('测试文本')
  await d.locator('.cm-content').click()
  await page.keyboard.press('Control+End')
  await page.keyboard.insertText('second')
  await button(page,'对比更改').click()
  await expect(d.locator('.cm-changedLine').first()).toBeVisible()
  await button(d,'保存修改').click()
  await button(page,'写入文件').click()
  await expect(d).toBeHidden()
  await button(page,'下载 '+f).click()
  const ready=page.waitForEvent('download')
  await button(page,'开始下载').click()
  const downloaded=await ready
  expect(readFileSync(await downloaded.path(),'utf8')).toBe(original+'second')
  await button(d,'关闭').last().click()
  await page.getByText(f,{exact:true}).click({button:'right'})
  await page.getByRole('menuitem',{name:'重命名或移动'}).click()
  await d.getByLabel('名称',{exact:true}).fill('changed.json')
  await button(d,'保存修改').click()
  await expect(d).toBeHidden()
  await button(page,'changed.json 更多操作').click()
  await page.getByRole('menuitem',{name:'复制到其他节点'}).click()
  await expect(button(d,'开始复制')).toBeDisabled()
  await d.getByLabel('目标节点').selectOption({index:1})
  await button(d,'浏览').click()
  await expect(d.getByText('没有子目录，可使用当前目录。')).toBeVisible()
  await d.getByLabel('目标文件名').fill('replica.json')
  await button(d,'开始复制').click()
  await expect(d.getByText(/已复制并通过 SHA-256 核验/)).toBeVisible()
  await button(d,'关闭').last().click()
  await button(page,'changed.json 更多操作').click()
  await page.getByRole('menuitem',{name:'删除'}).click()
  await expect(button(d,'永久删除')).toBeDisabled()
  await d.getByRole('textbox').fill('changed.json')
  await button(d,'永久删除').click()
  await expect(page.locator('.files-table').getByText('changed.json')).toHaveCount(0)
}

async function modules(page:Page) {
  const d=page.getByRole('dialog')
  await nav(page,'系统服务')
  await compact(page,'.unit-table')
  await button(page,'nginx.service 操作').click()
  await page.getByRole('menuitem',{name:'停止',exact:true}).click()
  await expect(d).toContainText('systemctl stop nginx.service')
  await button(d,'停止').click()
  await expect(page.locator('.unit-table tr').filter({hasText:'nginx.service'})).toContainText('dead')
  await nav(page,'系统日志')
  await expect(page.getByText(/配置已加载/).first()).toBeVisible()
  await nav(page,'存储分析')
  await button(page,'开始扫描').click()
  await expect(page.locator('.disk-table .entry-name[title="/var"]')).toBeVisible()
  await button(page,'查找大文件').click()
  await button(page,'开始扫描').click()
  await expect(page.getByText(/archive.tar/).first()).toBeVisible()
  await nav(page,'安全中心')
  await expect(page.getByText(/192.0.2.123/).first()).toBeVisible()
  await nav(page,'防火墙')
  await expect(page.getByText(/443/).first()).toBeVisible()
  await nav(page,'审计日志')
  await button(page,'校验完整性').click()
  await expect(page.getByText(/最近一次校验于/)).toBeVisible()
}

async function setupAlerts(page:Page) {
  await nav(page,'告警中心')
  const d=page.getByRole('dialog')
  await button(page,'告警规则').click()
  await d.getByRole('spinbutton',{name:/根分区/}).fill('70')
  await d.getByRole('spinbutton',{name:/连续达到阈值/}).fill('1')
  await button(d,'保存规则').click()
  await expect(page.locator('.alert-foot')).toContainText('70%')
}

async function alerts(page:Page) {
  await nav(page,'告警中心')
  const d=page.getByRole('dialog'),node=state.nodes[5]
  const row=page.locator('.alert-row').filter({hasText:node.name})
  // Setup ran before the terminal and file scenarios. Wait for the next
  // shared observation if those scenarios finished in under 20 seconds.
  await expect(row).toContainText('根分区空间不足',{timeout:45_000})
  await button(row,'详情').click()
  await button(d,'维护静默').click()
  await button(d,'确认静默').click()
  await expect(row).toContainText('已静默')
  await button(row,'确认').click()
  await button(d,'确认接手').click()
  await expect(row).toContainText('已确认')
  await page.getByRole('button',{name:/维护静默.*1/}).click()
  await button(row,'调整静默').click()
  await d.getByRole('combobox',{name:'静默时长'}).selectOption('0')
  await button(d,'结束静默').click()
  await expect(page.getByText('没有维护中的节点')).toBeVisible()
}

async function factors(page:Page) {
  const other=await page.context().newPage()
  await other.goto('/')
  await expect(other.getByRole('navigation')).toBeVisible()
  await nav(page,'平台设置')
  await button(page,'启用两步验证').click()
  const d=page.getByRole('dialog')
  await d.locator('input[type=password]').fill(state.login)
  await button(d,'下一步').click()
  const secret=await d.locator('.qr-box code').innerText()
  const code=new TOTP({secret}).generate()
  await d.getByPlaceholder('输入 6 位动态口令').fill(code)
  await button(d,'验证并启用').click()
  const recovery=page.locator('.recovery-codes code')
  await expect(recovery).toHaveCount(8)
  await expect(other.getByRole('navigation')).toHaveCount(0)
  await expect(other.getByRole('heading',{name:'登录 Portal'})).toBeVisible()
  await other.close()
  const once=await recovery.first().innerText()
  await expect(button(page,'返回登录')).toBeDisabled()
  await page.getByRole('checkbox').check()
  await button(page,'返回登录').click()
  await login(page)
  await page.getByPlaceholder('输入验证码').fill(once)
  await button(page,'验证并登录').click()
  await expect(page.getByRole('navigation')).toBeVisible()
  await nav(page,'成员权限')
  await button(page,'调整策略').click()
  await d.getByText('所有成员',{exact:true}).click()
  await d.locator('input[type=password]').fill(state.login)
  await d.getByPlaceholder('输入 6 位动态口令').fill(new TOTP({secret}).generate({timestamp:Date.now()+30_000}))
  await button(d,'应用策略').click()
  await expect(d).toBeHidden()
  await expect(page.locator('.policy-card')).toContainText('所有成员')
  await button(page,'添加成员').click()
  await d.getByPlaceholder('2–40 个字符').fill('reader')
  await d.locator('input[type=password]').fill(state.login)
  await button(d,'创建成员').click()
  await expect(page.locator('.member-table')).toContainText('待绑定')
  await nav(page,'平台设置')
  await expect(page.getByText('策略要求')).toBeVisible()
  await expect(page.getByText(/剩余 7 个/)).toBeVisible()
  await button(page,'退出登录').click()
  const memberLogin=async(pw:string)=>{
    await page.getByPlaceholder('输入平台账号').fill('reader')
    await page.getByPlaceholder('输入密码').fill(pw)
    await button(page,'登录').click()
  }
  await memberLogin(state.login)
  await expect(page.getByRole('heading',{name:'设置新密码'})).toBeVisible()
  const inputs=page.locator('.auth-card input[type=password]')
  const next=state.login+'r'
  await inputs.nth(0).fill(state.login)
  await inputs.nth(1).fill(next)
  await inputs.nth(2).fill(next)
  await button(page,'修改并重新登录').click()
  await memberLogin(next)
  await expect(page.getByRole('heading',{name:'启用两步验证'})).toBeVisible()
  await expect(page.getByRole('navigation')).toHaveCount(0)
  await inputs.fill(next)
  await button(page,'下一步').click()
  const readerSecret=await page.locator('.qr-box code').innerText()
  await page.getByPlaceholder('输入 6 位动态口令').fill(new TOTP({secret:readerSecret}).generate())
  await button(page,'验证并启用').click()
  await expect(recovery).toHaveCount(8)
  const readerCode=await recovery.first().innerText()
  await page.getByRole('checkbox').check()
  await button(page,'返回登录').click()
  await memberLogin(next)
  await page.getByPlaceholder('输入验证码').fill(readerCode)
  await button(page,'验证并登录').click()
  await expect(page.getByRole('navigation')).toBeVisible()
  await expect(button(page.getByRole('navigation'),'成员权限')).toHaveCount(0)
  await expect(button(page.getByRole('navigation'),'SSH 工作台')).toHaveCount(0)
  expect(await page.evaluate(()=>JSON.stringify(localStorage).includes('PRIVATE KEY')||JSON.stringify(sessionStorage).includes('PRIVATE KEY'))).toBeFalsy()
}

test('standalone HTTPS • multi-host administration',async({page})=>{
  const errors:string[]=[]
  page.on('pageerror',err=>errors.push(err.name))
  await page.goto('/')
  await test.step('initialize the first pinned SSH node, add password and key nodes',async()=>{
    await login(page)
    await provision(page)
    await compact(page,'.hosts-table')
    await setupAlerts(page)
  })
  // A new document isolates failures, while one in-memory login avoids
  // storing cookies or exercising the login throttle in unrelated checks.
  for(const [name,run] of [
    ['scoped rollups, chart inspection and CSV export',trends],
    ['WSS, focus, split, drag, search, paste, navigation and close',terminal],
    ['SFTP file editing, compare, download, move and delete',files],
    ['systemd, journal, disk, access controls and audit',modules],
    ['alert rule, handling, targeted maintenance and reactivation',alerts],
    ['MFA policy, one-use recovery, restricted enrollment and viewer scope',factors],
  ] as const) {
    await test.step(name,async()=>{
      const next=await page.context().newPage()
      next.on('pageerror',err=>errors.push(err.name))
      try {
        await next.goto('/')
        await run(next)
      } catch(err) {
        errors.push(name+'\n'+(err as Error).stack)
      } finally {
        await next.close()
      }
    })
  }
  expect(errors).toEqual([])
})
