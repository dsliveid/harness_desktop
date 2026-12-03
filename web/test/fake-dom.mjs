/**
 * 极简 DOM 桩：只为测基线 UI 的**启动分支**（离线错误态 / 能力置灰）。
 *
 * 为什么不引 jsdom：
 *   1. 基线是零运行时依赖的兜底界面，为一个 260 行的 main.ts 拉进 jsdom（含大量
 *      传递依赖）不划算；
 *   2. 我们要验证的是「状态文案与按钮门禁的逻辑」，不是 DOM 引擎行为。
 *
 * 风险与对策：桩只支持本项目实际用到的少数选择器，一旦 main.ts 新增选择器这里会
 * 直接 throw（而不是静默返回 null 造成假绿）。另外 assertHtmlCoverage() 会拿真实
 * index.html 反查桩里的 id / data-cmd / data-reason-for，防止 HTML 改了桩没跟。
 */

/** 元素桩。classList 由 className 推导，避免维护两份状态 */
class FakeElement {
  constructor(tag, { id = '', className = '', dataset = {}, value = '' } = {}) {
    this.tagName = tag.toUpperCase()
    this.id = id
    this.className = className
    this.dataset = { ...dataset }
    this.textContent = ''
    this.disabled = false
    /** `<input>` 的当前值（受控于测试，main.ts 会读写它） */
    this.value = value
    /**
     * `hidden` 属性：main.ts 用它做区块显隐（配对表单 / 解除配对互斥）。
     * 默认 false —— 与浏览器一致（没有 hidden 属性就是可见）。
     */
    this.hidden = false
    this.attributes = new Map()
    this.children = []
    this.parent = null
    this.listeners = new Map()
  }

  get classList() {
    // 返回一个「既是数组、又带 add/remove/contains」的对象：
    // main.ts 既用它做 `.includes()` 判断，也用 `.add()/.remove()` 改类名。
    // 真实浏览器里 classList 是 DOMTokenList（不是数组），但本项目只用到这三个
    // 方法 + 数组式遍历，用「数组挂方法」最省事且行为一致。
    const self = this
    const list = self.className.split(/\s+/).filter(Boolean)
    list.add = (...names) => {
      const set = new Set(self.className.split(/\s+/).filter(Boolean))
      for (const n of names) set.add(n)
      self.className = [...set].join(' ')
    }
    list.remove = (...names) => {
      const set = new Set(self.className.split(/\s+/).filter(Boolean))
      for (const n of names) set.delete(n)
      self.className = [...set].join(' ')
    }
    list.contains = (name) => self.className.split(/\s+/).filter(Boolean).includes(name)
    // main.ts 用 `classList.toggle(name, force)` 做登录输入框的校验高亮切换
    // （有 force 参数时行为同 add/remove）。
    list.toggle = (name, force) => {
      const set = new Set(self.className.split(/\s+/).filter(Boolean))
      const has = set.has(name)
      const want = force === undefined ? !has : Boolean(force)
      if (want) set.add(name)
      else set.delete(name)
      self.className = [...set].join(' ')
      return want
    }
    return list
  }

  append(...kids) {
    for (const k of kids) {
      k.parent = this
      this.children.push(k)
    }
    return this
  }

  setAttribute(name, value) {
    this.attributes.set(name, String(value))
  }

  removeAttribute(name) {
    this.attributes.delete(name)
  }

  getAttribute(name) {
    return this.attributes.has(name) ? this.attributes.get(name) : null
  }

  addEventListener(type, fn) {
    const list = this.listeners.get(type) ?? []
    list.push(fn)
    this.listeners.set(type, list)
  }

  /** 测试用：手动触发事件 */
  fire(type) {
    for (const fn of this.listeners.get(type) ?? []) fn({ type, target: this })
  }

  /** 自身 + 全部后代（深度优先） */
  walk(out = []) {
    out.push(this)
    for (const c of this.children) c.walk(out)
    return out
  }

  querySelectorAll(selector) {
    return this.walk().slice(1).filter((el) => matches(el, selector))
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] ?? null
  }
}

/**
 * 选择器匹配：只实现本项目用到的四种写法。
 * 未知写法直接抛 —— 宁可测试红，也不要静默取不到元素。
 */
function matches(el, selector) {
  if (selector.startsWith('#')) return el.id === selector.slice(1)
  if (selector === '.line-detail') return el.classList.includes('line-detail')
  if (selector === 'button[data-cmd]') return el.tagName === 'BUTTON' && 'cmd' in el.dataset
  const reason = /^\[data-reason-for="(.+)"\]$/.exec(selector)
  if (reason) return el.dataset['reasonFor'] === reason[1]
  throw new Error(`[FakeDom] 不支持的 selector：${selector}（请同步更新 test/fake-dom.mjs）`)
}

/** 造一棵与 index.html 结构一致的镜像树 */
export function createDocument() {
  const app = new FakeElement('div', { id: 'app' })

  /**
   * 状态行（2026-12 起是「运行状态」分组里的一行，不再是独立卡片）：
   * 结构为 `.status-row[data-state]` 内含 `.dot` 与 `.line-detail`。
   * main.ts 只依赖 `.line-detail` 与 `dataset.state`，故桩只建这两项 + 语义 label。
   */
  const mkStatus = (id, name) => {
    const row = new FakeElement('div', { id, className: 'status-row' })
    const dot = new FakeElement('span', { className: 'dot' })
    const label = new FakeElement('span', { className: 'status-name' })
    label.textContent = name
    const detail = new FakeElement('span', { className: 'line-detail' })
    row.append(dot, label, detail)
    return row
  }
  const server = mkStatus('server-status', '服务端')
  // 执行引擎状态行：与真实 index.html 的 #runner-status 对应。
  const runner = mkStatus('runner-status', '执行引擎')
  const capability = mkStatus('capability-status', '本机能力')

  const statusPanel = new FakeElement('section', { className: 'panel' })
  statusPanel.append(server, runner, capability)

  const buttons = {}

  // 服务端连接区（常显，与配对态无关）：**全页唯一的地址输入框**。
  // 2026-12：原配对表单里的 #pair-server 已删除，地址统一在这里填。
  // id="server-config" 必须与真实 index.html 一致（assertHtmlCoverage 反查覆盖）。
  const serverConfig = new FakeElement('section', { id: 'server-config', className: 'panel' })
  const serverConfigTitle = new FakeElement('h2', { className: 'line-title' })
  const serverCurrent = new FakeElement('p', { id: 'server-current', className: 'hint' })
  const serverUrl = new FakeElement('input', { id: 'server-url', value: '' })
  serverConfig.append(serverConfigTitle, serverCurrent)
  {
    const field = new FakeElement('div', { className: 'field' })
    field.append(serverUrl)
    serverConfig.append(field)
  }

  // 配对表单区块：id="pairing"，未配对时显示。
  // 2026-12：只剩配对码 + 设备名两个输入框（地址已移到 #server-config）。
  // 桩必须与真实 index.html 的 id 完全一致，否则 main.ts 读不到 input.value
  // 会静默走默认值（假绿）。
  const pairing = new FakeElement('section', { id: 'pairing', className: 'panel' })
  const pairingTitle = new FakeElement('h2', { className: 'line-title' })
  const pairCode = new FakeElement('input', { id: 'pair-code', value: '' })
  const pairName = new FakeElement('input', { id: 'pair-name', value: 'harness-desktop' })
  const pairCodeField = new FakeElement('div', { className: 'field' })
  pairCodeField.append(pairCode)
  const pairNameField = new FakeElement('div', { className: 'field' })
  pairNameField.append(pairName)
  pairing.append(pairingTitle, pairCodeField, pairNameField)
  {
    const wrap = new FakeElement('div', { className: 'action' })
    const btn = new FakeElement('button', { dataset: { cmd: 'pair_device' } })
    const reason = new FakeElement('p', {
      className: 'reason',
      dataset: { reasonFor: 'pair_device' },
    })
    wrap.append(btn, reason)
    pairing.append(wrap)
    buttons['pair_device'] = { btn, reason }
  }
  // 初始隐藏：真实 HTML 带 hidden，由 device_status 决定是否显示
  pairing.hidden = true

  // 底部操作区（id="actions"，常显）：绑定状态回显 + 保存配置 + 进入主界面 +
  // 分隔线 + 解除配对。2026-12：原 #device-binding 面板取消，并入这里。
  const actions = new FakeElement('section', { id: 'actions', className: 'panel' })
  const actionsTitle = new FakeElement('h2', { className: 'line-title' })
  const bindingStatus = new FakeElement('p', {
    id: 'binding-status',
    className: 'hint binding-status',
  })
  actions.append(actionsTitle, bindingStatus)

  const actionGrid = new FakeElement('div', { className: 'action-grid' })
  actions.append(actionGrid)

  // 保存配置 → set_server_base_url（地址输入框在 #server-config）
  {
    const wrap = new FakeElement('div', { className: 'action' })
    const btn = new FakeElement('button', { dataset: { cmd: 'set_server_base_url' } })
    const reason = new FakeElement('p', {
      className: 'reason',
      dataset: { reasonFor: 'set_server_base_url' },
    })
    wrap.append(btn, reason)
    actionGrid.append(wrap)
    buttons['set_server_base_url'] = { btn, reason }
  }

  // 进入主界面 → open_web_ui（与保存配置并列，互不连带 —— 需求1）
  {
    const wrap = new FakeElement('div', { className: 'action' })
    const btn = new FakeElement('button', { dataset: { cmd: 'open_web_ui' } })
    const reason = new FakeElement('p', {
      className: 'reason',
      dataset: { reasonFor: 'open_web_ui' },
    })
    wrap.append(btn, reason)
    actionGrid.append(wrap)
    buttons['open_web_ui'] = { btn, reason }
  }

  // 「退出登录」已移除（2026-11）：桌面端绑定即登录、不暴露账号密码，也就不存在
  // 「已登录想退出」的独立诉求 —— 登出后壳会在下次启动用设备令牌换回会话，
  // 用户点它只会得到「什么都没发生」。想彻底断开用「解除配对」。
  //
  // 「检查更新 / 打开设置 / 查看日志」已移除（2026-12）：三者是壳内辅助动作，
  // 在界面上占三个同权重按钮却与日常操作无关。桩里同样不再建模，这样
  // 「从 HTML 到桩」的反查一旦发现残留 data-cmd 就会立刻报错（护栏生效）。

  // 分隔线 + 解除配对区块（id 与 index.html 一致，反查覆盖会校验）
  const dangerDivider = new FakeElement('div', { id: 'danger-divider', className: 'divider' })
  actions.append(dangerDivider)
  const unpairBlock = new FakeElement('div', { id: 'unpair-block', className: 'action' })
  actions.append(unpairBlock)
  for (const cmd of ['unpair_device']) {
    const btn = new FakeElement('button', { dataset: { cmd } })
    const reason = new FakeElement('p', {
      className: 'reason',
      dataset: { reasonFor: cmd },
    })
    unpairBlock.append(btn, reason)
    buttons[cmd] = { btn, reason }
  }

  const diag = new FakeElement('p', { id: 'diag', className: 'diag' })
  const foot = new FakeElement('footer', { className: 'foot' })
  foot.append(diag)

  app.append(statusPanel, serverConfig, pairing, actions, foot)

  const doc = {
    readyState: 'loading',
    listeners: new Map(),
    body: app,
    // document 级查询必须包含根节点自身（真实 document.querySelector('#app') 能命中）
    querySelector: (sel) => app.walk().find((el) => matches(el, sel)) ?? null,
    querySelectorAll: (sel) => app.walk().filter((el) => matches(el, sel)),
    addEventListener(type, fn) {
      const list = doc.listeners.get(type) ?? []
      list.push(fn)
      doc.listeners.set(type, list)
    },
    fire(type) {
      for (const fn of doc.listeners.get(type) ?? []) fn({ type })
    },
  }
  return { doc, buttons, server, capability, diag }
}

/**
 * 反查真实 index.html 与桩是否脱节：
 * 抽取 html 里的 id / data-cmd / data-reason-for，逐个确认桩里存在。
 * 这是「防止 HTML 改了、桩没改，测试假绿」的护栏。
 */
export function assertHtmlCoverage(html, built) {
  const ids = [...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1])
  for (const id of ids) {
    if (!built.doc.querySelector(`#${id}`)) {
      throw new Error(`[FakeDom] index.html 的 #${id} 未在测试桩中建模`)
    }
  }
  const cmds = [...html.matchAll(/data-cmd="([^"]+)"/g)].map((m) => m[1])
  for (const cmd of cmds) {
    if (!built.buttons[cmd]) throw new Error(`[FakeDom] index.html 的 data-cmd=${cmd} 未建模`)
  }
  const reasons = [...html.matchAll(/data-reason-for="([^"]+)"/g)].map((m) => m[1])
  for (const cmd of reasons) {
    if (!built.doc.querySelector(`[data-reason-for="${cmd}"]`)) {
      throw new Error(`[FakeDom] index.html 的 data-reason-for=${cmd} 未建模`)
    }
  }
  return { ids: ids.length, cmds: cmds.length, reasons: reasons.length }
}
