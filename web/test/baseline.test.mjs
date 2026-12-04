/**
 * 基线 UI 启动分支单测（node:test + 自建 DOM 桩）。
 *
 * 为什么必须测这块：§14.5 的核心要求不是「界面好看」，而是**服务端不可达时不得白屏**
 * 且**能力不足时按钮提前置灰**。这两条是兜底界面的存在意义，必须有回归护栏。
 */

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import path from 'node:path'

import { assertHtmlCoverage, createDocument } from './fake-dom.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
// Windows 上动态 import 必须转成 file:// URL，否则 Node 会把 `D:` 当成协议报
// ERR_UNSUPPORTED_ESM_URL_SCHEME
const BASELINE = pathToFileURL(path.join(here, '.build/baseline.mjs')).href
const INDEX_HTML = path.join(here, '../index.html')

/** 等所有微任务/宏任务落地（bootstrap 内部有两级 await） */
async function flush(rounds = 6) {
  for (let i = 0; i < rounds; i += 1) {
    await new Promise((r) => setImmediate(r))
  }
}

/**
 * 在指定环境（document / location / fetch / __TAURI__）下加载一份**全新**的基线模块。
 * 用递增 query 破 ESM 模块缓存，否则第二次 import 会拿到上一用例的副作用。
 */
let caseSeq = 0
async function loadBaseline({ fetchImpl, tauri, confirmImpl }) {
  const { doc, buttons, server, capability, diag } = createDocument()
  globalThis.document = doc
  globalThis.location = { origin: 'http://127.0.0.1:7777', href: 'http://127.0.0.1:7777/' }
  globalThis.fetch = fetchImpl
  // 基线界面用 confirm 做不可逆操作的二次确认。Node 里没有它，
  // 不桩就会在点「解除配对」时抛 ReferenceError（与真实浏览器行为不符）。
  globalThis.confirm = confirmImpl ?? (() => true)
  if (tauri) globalThis.__TAURI__ = tauri
  else delete globalThis.__TAURI__

  caseSeq += 1
  await import(`${BASELINE}?case=${caseSeq}`)
  // readyState=loading → 走 DOMContentLoaded 分支（与真实浏览器一致）
  doc.fire('DOMContentLoaded')
  await flush()
  // 表单区块与输入框：供配对 / 地址锁定相关用例断言显隐与取值
  // 2026-12 两轮调整后：
  // - `#pair-server` / `#device-binding` / `#server-config` 均已移除；
  // - 地址框 `#server-url` 现在是 #pairing 里的第一项；
  // - 已配对时地址走 `#bound-server` 只读回显。
  const pairingSection = doc.querySelector('#pairing')
  const unpairBlock = doc.querySelector('#unpair-block')
  const boundServerSection = doc.querySelector('#bound-server')
  const bindingStatus = doc.querySelector('#binding-status')
  const pairCode = doc.querySelector('#pair-code')
  const pairName = doc.querySelector('#pair-name')
  const serverUrl = doc.querySelector('#server-url')
  return {
    doc,
    buttons,
    server,
    capability,
    diag,
    pairingSection,
    unpairBlock,
    boundServerSection,
    bindingStatus,
    pairCode,
    pairName,
    serverUrl,
  }
}

/**
 * 造一个假壳：supported 决定能力清单，行为由各用例通过 extra 补充。
 *
 * ⚠️ `device_status` 必须返回**符合契约**的对象（含布尔 `paired`），不能落到默认的
 * `{ ok: true, cmd }`：那会被 `parseDeviceStatus` 判为「读不出」，从而把解除配对置灰，
 * 让「壳能力齐备 ⇒ 全部可点」这类用例意外失败（且失败原因与用例意图无关）。
 *
 * `signedIn` 与 `paired` **正交**：默认 false 表示「已配对但会话未就绪」这个常态
 * （壳会用设备令牌自动续期，见 hd-host `plan_reinject_step`）。
 */
function fakeTauri(
  supported,
  {
    paired = false,
    deviceId = null,
    online = false,
    signedIn = false,
    userLabel = null,
    serverBaseUrl = null,
  } = {},
) {
  return {
    core: {
      invoke: async (cmd) => {
        if (cmd === 'list_commands') return supported
        if (cmd === 'device_status') {
          return {
            paired,
            online,
            device_id: deviceId,
            app_version: '0.1.0',
            protocol_ok: true,
            signed_in: signedIn,
            user_label: userLabel,
            server_base_url: serverBaseUrl ?? 'http://127.0.0.1:5611',
          }
        }
        return { ok: true, cmd }
      },
    },
  }
}

const detail = (section) => section.querySelector('.line-detail')

/* ============ 项4：操作反馈三态（ok / warn / error） ============ */

/**
 * 三态判定的单测直接打 `desktop/actionFeedback.ts`（纯函数），不驱动 DOM。
 *
 * 为什么不做成「点按钮看文案」：三态里最关键的中间档（已保存但未下发）需要壳返回
 * `{ roots, pushed:false, warning }`，用 DOM 桩模拟也可以，但判定逻辑本身与 DOM 无关；
 * 单独测纯函数能让三条分支一一对应、失败时报错直指分支名。
 */
const ACTION_FEEDBACK_MOD = pathToFileURL(path.join(here, '.build/actionFeedback.mjs')).href

test('三态①：下发成功 → 文案「已保存并同步」，色调 ok（不是 warn/error）', async () => {
  const { describeActionResult, toneToReasonClass } = await import(ACTION_FEEDBACK_MOD)

  const fb = describeActionResult(
    'set_workspace_roots',
    { roots: ['C:\\ws'], pushed: true, warning: null },
    '已保存并同步到执行引擎',
  )
  assert.equal(fb.tone, 'ok')
  assert.match(fb.text, /已保存并同步/)
  assert.equal(toneToReasonClass(fb.tone), 'reason is-ok')
})

test('三态②：已保存但未下发 → warn 色 + 直接用后端 warning（绝不飘红）', async () => {
  const { describeActionResult, toneToReasonClass } = await import(ACTION_FEEDBACK_MOD)

  const warning = '工作区配置已保存，但未能同步到执行引擎：Runner 未运行。请重试或重启客户端'
  const fb = describeActionResult(
    'set_workspace_roots',
    { roots: ['C:\\ws'], pushed: false, warning },
    '已保存并同步到执行引擎',
  )
  // 🔴 核心断言：这一档**不是** error。红字只留给真故障。
  assert.equal(fb.tone, 'warn', '「已保存但未下发」不是故障，必须是 warn 而非 error')
  assert.equal(toneToReasonClass(fb.tone), 'reason is-warn')
  // 文案必须原样采用后端下发的 warning（后端才知道具体原因）
  assert.equal(fb.text, warning)
  // 且不能说成「未成功」——那是改造前的错误措辞
  assert.doesNotMatch(fb.text, /未成功/)
  assert.match(fb.text, /已保存/)
})

test('三态②兜底：pushed=false 但后端没给 warning → 用内置兜底文案且仍为 warn', async () => {
  const { describeActionResult, DEGRADED_PUSH_FALLBACK } = await import(ACTION_FEEDBACK_MOD)

  for (const warning of [null, '', '   ']) {
    const fb = describeActionResult(
      'set_workspace_roots',
      { roots: [], pushed: false, warning },
      '已保存并同步到执行引擎',
    )
    assert.equal(fb.tone, 'warn')
    assert.equal(fb.text, DEGRADED_PUSH_FALLBACK)
    // 兜底文案也必须说清「已保存」（否则与事实矛盾）
    assert.match(fb.text, /已保存/)
    assert.match(fb.text, /重试|重启/)
  }
})

test('三态③：null（真失败/无壳）→ error 色，沿用「未成功」文案', async () => {
  const { describeActionResult, toneToReasonClass } = await import(ACTION_FEEDBACK_MOD)

  const fb = describeActionResult('unpair_device', null, '已解除配对')
  assert.equal(fb.tone, 'error')
  assert.equal(toneToReasonClass(fb.tone), 'reason is-error')
  assert.match(fb.text, /未成功/)
  assert.match(fb.text, /unpair_device/)
})

test('非工作区结果（无 pushed 字段）按普通命令处理 → ok，不误判成 warn', async () => {
  const { describeActionResult } = await import(ACTION_FEEDBACK_MOD)

  // 壳若返回一个没有三态契约的对象（如 unpair 的空对象），不能因为「不是 null」
  // 就当成 pushed=false 去打黄字；它属于普通成功。
  const fb = describeActionResult('unpair_device', {}, '已解除配对')
  assert.equal(fb.tone, 'ok')
  assert.equal(fb.text, '已解除配对')
})

test('端到端：点按钮后发起的命令，reason 行带上对应的色调类', async () => {
  // 2026-12 起界面上的「基础按钮」是 open_web_ui（检查更新 / 打开设置 / 查看日志
  // 已移除），三态色调的端到端回归改由它承载。
  const { buttons } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: {
      core: {
        invoke: async (cmd) => {
          if (cmd === 'list_commands') return ['open_web_ui']
          throw new Error('壳内业务失败')
        },
      },
    },
  })

  buttons['open_web_ui'].btn.fire('click')
  await flush()
  // null → error：真失败才飘红
  assert.match(buttons['open_web_ui'].reason.className, /is-error/)

  const okCase = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: fakeTauri(['open_web_ui']),
  })
  okCase.buttons['open_web_ui'].btn.fire('click')
  await flush()
  // 正常成功 → is-ok（不是默认的 warn）
  assert.match(okCase.buttons['open_web_ui'].reason.className, /is-ok/)
})

test('进入主界面：能力齐备时可点、点击发起 open_web_ui 并展示反馈文案', async () => {
  const { buttons, capability } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: fakeTauri(
      ['open_web_ui', 'unpair_device', 'pair_device', 'runner_status'],
      { paired: true, deviceId: 'dev-1', online: true, signedIn: true, userLabel: 'alice' },
    ),
  })

  // 未点击前：无 reason（门禁全过）
  assert.equal(buttons['open_web_ui'].btn.disabled, false)

  buttons['open_web_ui'].btn.fire('click')
  await flush()
  // 成功 → is-ok + 反馈文案（manual fallback 入口的存在性回归）
  assert.match(buttons['open_web_ui'].reason.className, /is-ok/)
  assert.match(buttons['open_web_ui'].reason.textContent, /主界面/)
  assert.ok(capability)
})

test('DOM 桩与真实 index.html 结构一致（防止桩脱节导致假绿）', async () => {
  const html = await readFile(INDEX_HTML, 'utf8')
  const built = createDocument()
  const stat = assertHtmlCoverage(html, built)
  // 至少要有 2 个状态卡、3 个按钮，否则下面的断言会失去意义
  assert.ok(stat.cmds >= 3, `按钮数异常：${stat.cmds}`)
  assert.ok(stat.ids >= 4, `id 数异常：${stat.ids}`)
})

test('服务端不可达：展示「服务端不可达，当前为内置基线，仅可查看本地信息」而非白屏', async () => {
  const { server, diag } = await loadBaseline({
    // 模拟网络错误（浏览器里 fetch 失败表现为 TypeError，这里等价模拟）
    fetchImpl: async () => {
      throw new TypeError('Failed to fetch')
    },
  })

  assert.equal(server.dataset['state'], 'error')
  const text = detail(server).textContent
  assert.match(text, /服务端不可达/)
  assert.match(text, /当前为内置基线/)
  assert.match(text, /仅可查看本地信息/)
  assert.match(text, /网络不可达/)
  // 「不白屏」的可观测代理指标：诊断行必须被填充
  assert.match(diag.textContent, /http:\/\/127\.0\.0\.1:7777/)
})

test('本地文件加载（origin=null）：给出可解释文案而非 "null/healthz" 报错', async () => {
  const { doc, server } = createDocument()
  globalThis.document = doc
  // file:// 场景下浏览器里 location.origin 就是字符串 "null"
  globalThis.location = { origin: 'null', href: 'file:///D:/baseline/index.html' }
  let fetched = false
  globalThis.fetch = async () => {
    fetched = true
    return { ok: true, json: async () => ({}) }
  }
  delete globalThis.__TAURI__

  caseSeq += 1
  await import(`${BASELINE}?case=${caseSeq}`)
  doc.fire('DOMContentLoaded')
  await flush()

  assert.equal(server.dataset['state'], 'error')
  assert.match(server.querySelector('.line-detail').textContent, /本地文件方式加载/)
  // 关键：连 fetch 都不该发出（否则控制台会出现 "null/healthz" 的费解报错）
  assert.equal(fetched, false)
})

test('服务端探测超时：文案标注 3s 超时且仍落在错误态', async () => {
  const { server } = await loadBaseline({
    fetchImpl: async () => {
      const err = new Error('aborted')
      err.name = 'AbortError'
      throw err
    },
  })

  assert.equal(server.dataset['state'], 'error')
  assert.match(detail(server).textContent, /3s 超时/)
})

test('服务端可达：展示版本与协议号', async () => {
  const { server, diag } = await loadBaseline({
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ status: 'ok', version: '1.2.3', protocol_version: '7' }),
    }),
  })

  assert.equal(server.dataset['state'], 'ok')
  assert.match(detail(server).textContent, /v1\.2\.3/)
  assert.match(detail(server).textContent, /协议 7/)
  assert.match(diag.textContent, /1\.2\.3/)
})

test('浏览器端（无 __TAURI__）：所有按钮置灰并写明「当前为浏览器端」', async () => {
  const { buttons, capability } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
  })

  // 2026-12 两轮移除后界面只剩 3 个按钮：
  // 检查更新/打开设置/查看日志（第一轮）、保存配置（第二轮）均已移除。
  for (const cmd of ['pair_device', 'open_web_ui', 'unpair_device']) {
    assert.equal(buttons[cmd].btn.disabled, true, `${cmd} 应置灰`)
    // 置灰必须同时给原因：只置灰不解释会让用户以为程序坏了
    assert.match(buttons[cmd].reason.textContent, /当前为浏览器端/)
    assert.match(buttons[cmd].btn.getAttribute('title') ?? '', /当前为浏览器端/)
  }
  // 浏览器端不是故障 → warn 而非 error
  assert.equal(capability.dataset['state'], 'warn')
})

test('壳缺命令：只有缺失项置灰且 reason 带命令名，其余可点', async () => {
  const { buttons, capability } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    // 故意漏掉 open_web_ui
    tauri: fakeTauri(['pair_device', 'unpair_device']),
  })

  assert.equal(buttons['pair_device'].btn.disabled, true, '配对码为空，业务门禁先拦下')
  assert.equal(buttons['open_web_ui'].btn.disabled, true)
  // 无该命令 → 能力门禁优先报「版本过低」并带上命令名
  assert.match(buttons['open_web_ui'].reason.textContent, /版本过低/)
  assert.match(buttons['open_web_ui'].reason.textContent, /open_web_ui/)
  assert.equal(capability.dataset['state'], 'warn')
})

test('壳能力齐备且已配对：全部可点且不显示任何 reason', async () => {
  const { buttons, capability } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    // 必须列出界面上的**全部** data-cmd，否则 `summarizeCapability` 会因
    // 「有按钮不可用」而降级为 warn —— 这是真实行为，不是测试放宽。
    tauri: fakeTauri(
      ['open_web_ui', 'unpair_device', 'pair_device', 'runner_status'],
      // 解除配对要可点，前置条件是**已配对**（业务门禁，见 deviceBond.ts）
      { paired: true, deviceId: 'dev-1', online: true, signedIn: true, userLabel: 'alice' },
    ),
  })

  for (const cmd of ['open_web_ui', 'unpair_device']) {
    assert.equal(buttons[cmd].btn.disabled, false, `${cmd} 应可点`)
    assert.equal(buttons[cmd].reason.textContent, '')
  }
  assert.equal(capability.dataset['state'], 'ok')
})

test('🔴 回归：壳能力齐备但**未配对**时，解除配对必须置灰并引导去配对', async () => {
  // 这就是「明明没配对，为什么就到取消配对界面了」的直接防线。
  // 修复前：只要壳支持 unpair_device 就放开点击，与是否配对毫无关系。
  const { buttons } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: fakeTauri(['open_web_ui', 'unpair_device'], {
      paired: false,
    }),
  })

  assert.equal(buttons['unpair_device'].btn.disabled, true, '未配对时解除配对不可点')
  assert.match(buttons['unpair_device'].reason.textContent, /未配对/)
  // 其他按钮不受业务门禁影响
  assert.equal(buttons['open_web_ui'].btn.disabled, false)
})

test('壳能力齐备但 device_status 读不出：解除配对同样置灰（fail-closed）', async () => {
  const { buttons } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: {
      core: {
        invoke: async (cmd) => {
          if (cmd === 'list_commands') {
            return ['open_web_ui', 'unpair_device']
          }
          // 形状不合契约（缺 paired）→ 归一成 unknown → 不放行
          return { something: 'else' }
        },
      },
    },
  })

  assert.equal(buttons['unpair_device'].btn.disabled, true, '读不出状态时不得放行解除配对')
  assert.match(buttons['unpair_device'].reason.textContent, /paired|未知|不可识别/)
})

test('点击可用按钮：调用成功后在 reason 行给出人话反馈', async () => {
  const { buttons } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: fakeTauri(['open_web_ui']),
  })

  buttons['open_web_ui'].btn.fire('click')
  await flush()
  assert.match(buttons['open_web_ui'].reason.textContent, /主界面/)
})

/* ============ 配对界面（本次补齐的核心需求） ============ */

test('🔴 未配对时：配对表单可见、解除配对区块隐藏', async () => {
  // 需求：界面必须有配对入口，否则用户看到「请先输入配对码」却无处可输。
  const { pairingSection, unpairBlock } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: fakeTauri(['pair_device', 'unpair_device'], { paired: false }),
  })

  assert.equal(pairingSection.hidden, false, '未配对时配对表单必须可见')
  assert.equal(unpairBlock.hidden, true, '未配对时解除配对区块必须隐藏')
})

test('🔴 已配对时：解除配对区块可见、配对表单隐藏（两者互斥）', async () => {
  const { pairingSection, unpairBlock } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: fakeTauri(['pair_device', 'unpair_device'], {
      paired: true,
      deviceId: 'dev-9',
      online: true,
    }),
  })

  assert.equal(pairingSection.hidden, true, '已配对时不该再显示配对表单')
  assert.equal(unpairBlock.hidden, false)
})

test('🔴 已配对时：登录表单不再存在（绑定即登录，界面无账号密码入口）', async () => {
  // 本轮修的用户反馈：「桌面端已绑定设备，却仍被要求登录」。
  // 产品口径：配对码由已登录账号签发，配对响应里已带来会话，
  // 因此客户端不应再出现任何账号密码输入框。
  const { doc } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: fakeTauri(['check_update', 'unpair_device'], {
      paired: true,
      deviceId: 'dev-9',
      signedIn: false,
    }),
  })

  assert.equal(doc.querySelector('#sign-in'), null, '登录卡片必须彻底移除')
  assert.equal(doc.querySelector('#sign-username'), null, '不应残留用户名输入框')
  assert.equal(doc.querySelector('#sign-password'), null, '不应残留密码输入框')
  assert.equal(doc.querySelector('#sign-out-row'), null, '「退出登录」也应移除')
})

test('🔴 已配对但会话未就绪：界面不再提供登录入口（交给壳自动续期）', async () => {
  // 会话过期/session_invalid 时，壳会用设备令牌自动续期（plan_reinject_step）。
  // 界面若把用户引向「登录」，他会在界面上找不到任何登录入口 —— 纯误导。
  // 文案本身的措辞由 deviceBond.test.mjs 穷举（纯函数，更精确）。
  const { buttons, doc } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: fakeTauri(['unpair_device'], {
      paired: true,
      deviceId: 'dev-9',
      signedIn: false,
    }),
  })

  assert.equal(buttons['sign_in'], undefined, '不得存在登录按钮')
  assert.equal(doc.querySelector('#sign-in'), null, '不得存在登录卡片')
  // 解绑仍可用：配对态未变，用户始终有「彻底断开」的出路。
  assert.equal(buttons['unpair_device'].btn.disabled, false)
})

/* ============ 服务端地址（2026-12 第二轮：随配对保存并锁定） ============ */

test('🔴 需求1：服务端地址是设备配对表单的第一项', async () => {
  const html = await readFile(INDEX_HTML, 'utf8')
  const pairingStart = html.indexOf('id="pairing"')
  const pairingEnd = html.indexOf('</section>', pairingStart)
  assert.ok(pairingStart > 0, '必须存在 #pairing 面板')

  const pairingHtml = html.slice(pairingStart, pairingEnd)
  const urlIdx = pairingHtml.indexOf('id="server-url"')
  const codeIdx = pairingHtml.indexOf('id="pair-code"')
  const nameIdx = pairingHtml.indexOf('id="pair-name"')

  assert.ok(urlIdx > 0, '服务端地址框必须位于设备配对面板内')
  assert.ok(codeIdx > 0 && nameIdx > 0, '配对码与设备名也必须在配对面板内')
  // 🔴 需求1 的核心断言：地址必须排在配对码与设备名之前
  assert.ok(urlIdx < codeIdx, '服务端地址必须是配对表单的第一项（排在配对码之前）')
  assert.ok(urlIdx < nameIdx, '服务端地址必须是配对表单的第一项（排在设备名之前）')

  // 反向护栏：独立的「服务端连接」配置面板不得再存在（地址不再重复出现）
  const { doc } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: fakeTauri(['pair_device'], { paired: false }),
  })
  assert.equal(doc.querySelector('#server-config'), null, '独立的 #server-config 面板必须已移除')
})

test('🔴 需求3：界面上不再有「保存配置」按钮', async () => {
  const { doc, buttons } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: fakeTauri(['pair_device', 'open_web_ui', 'unpair_device'], { paired: false }),
  })

  assert.equal(
    buttons['set_server_base_url'],
    undefined,
    '「保存配置」按钮必须移除：地址随配对一起保存，不存在单独的保存动作',
  )
  // 反向护栏：HTML 里不得残留该 **data-cmd 属性**（不是任意文本提及 ——
  // 注释里说明「本页不再提供 set_server_base_url 入口」是记录变更原因的必要文字，
  // 用 includes 断言会被自己的注释判红，这是本项目真实踩过的坑）。
  const html = await readFile(INDEX_HTML, 'utf8')
  assert.ok(
    !html.includes('data-cmd="set_server_base_url"'),
    'index.html 不得残留 set_server_base_url 按钮入口',
  )
  assert.ok(doc)
})

test('🔴 需求2+3：配对成功即保存地址，且全程不弹任何 confirm', async () => {
  // 两个断言对象：
  // ① 配对请求确实带上了地址（保存动作由壳在 on_paired 里落 Profile）；
  // ② 全程 globalThis.confirm 调用次数为 0 —— 没有「将切换服务地址」之类的弹窗。
  let captured = null
  let confirmCalls = 0
  let paired = false
  const { buttons, serverUrl, pairCode } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    // 用桩替换 confirm：一旦被调用就计数
    confirmImpl: () => {
      confirmCalls += 1
      return true
    },
    tauri: {
      core: {
        invoke: async (cmd, args) => {
          if (cmd === 'list_commands') return ['pair_device', 'unpair_device']
          if (cmd === 'device_status') {
            return {
              paired,
              online: true,
              device_id: paired ? 'dev-new' : null,
              server_base_url: paired ? 'http://192.168.1.5:9000' : null,
            }
          }
          if (cmd === 'pair_device') {
            captured = args
            paired = true
            return { accepted: true, message: '配对成功' }
          }
          return null
        },
      },
    },
  })

  serverUrl.value = '192.168.1.5:9000'
  serverUrl.fire('input')
  pairCode.value = 'ABC123'
  pairCode.fire('input')
  await flush()
  buttons['pair_device'].btn.fire('click')
  await flush()

  assert.ok(captured, '应真的调用了 pair_device')
  assert.equal(
    captured.serverBaseUrl,
    'http://192.168.1.5:9000',
    '地址必须随配对请求一起提交（即「配对即保存」）',
  )
  assert.equal(confirmCalls, 0, '🔴 配对与保存全程不得弹出任何确认框')
})

test('🔴 需求2：未配对时地址可编辑（可填要连哪台服务端）', async () => {
  const { serverUrl } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: fakeTauri(['pair_device'], { paired: false }),
  })

  assert.equal(serverUrl.disabled, false, '未配对时地址必须可编辑')
})

test('🔴 需求2：已配对时地址锁定不可改，且改用只读区块回显', async () => {
  const { serverUrl, boundServerSection } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: fakeTauri(['unpair_device'], {
      paired: true,
      deviceId: 'dev-1',
      serverBaseUrl: 'http://192.168.1.5:5611',
    }),
  })

  assert.equal(serverUrl.disabled, true, '已配对时地址必须锁定（取消配对后才能再调整）')
  // 已配对时配对表单整块隐藏，但地址仍要以只读形式可见 —— 「不可改」不等于「不可见」
  assert.equal(boundServerSection.hidden, false, '已配对时必须显示只读的地址回显区块')
})

test('🔴 需求2：解除配对后地址重新可编辑', async () => {
  // 从「已配对」解绑回「未配对」，地址应重新可编辑 —— 这是需求2 的另一半。
  let paired = true
  const { buttons, serverUrl } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: {
      core: {
        invoke: async (cmd) => {
          if (cmd === 'list_commands') return ['pair_device', 'unpair_device']
          if (cmd === 'device_status') {
            return {
              paired,
              online: false,
              device_id: paired ? 'dev-1' : null,
              server_base_url: 'http://192.168.1.5:5611',
            }
          }
          // unpair_device 成功：返回 null（unit），同时模拟副作用
          paired = false
          return null
        },
      },
    },
  })

  assert.equal(serverUrl.disabled, true, '解绑前应处于锁定态')

  buttons['unpair_device'].btn.fire('click')
  await flush()

  assert.equal(serverUrl.disabled, false, '🔴 解除配对后地址必须重新可编辑')
})

test('🔴 服务端地址：device_status 回传的当前地址会回填（已配对时显示实际生效值）', async () => {
  // 用户配对时填的地址可能被壳归一（补协议/端口），回填让他看到实际生效值。
  const { serverUrl } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: fakeTauri(['unpair_device'], {
      paired: true,
      deviceId: 'dev-1',
      serverBaseUrl: 'http://192.168.1.5:5611',
    }),
  })

  assert.equal(serverUrl.value, 'http://192.168.1.5:5611')
})

test('🔴 服务端地址非法：前端拦下配对，不发起 IPC', async () => {
  let called = false
  const { buttons, serverUrl, pairCode } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: {
      core: {
        invoke: async (cmd) => {
          if (cmd === 'list_commands') return ['pair_device']
          if (cmd === 'device_status') return { paired: false }
          if (cmd === 'pair_device') {
            called = true
            return null
          }
          return null
        },
      },
    },
  })

  serverUrl.value = 'ftp://host:21'
  serverUrl.fire('input')
  pairCode.value = 'ABC123'
  pairCode.fire('input')
  await flush()

  assert.equal(buttons['pair_device'].btn.disabled, true, '地址非法时配对按钮应置灰')
  buttons['pair_device'].btn.fire('click')
  await flush()
  assert.equal(called, false, '非法地址不应发起 IPC')
})


test('服务端地址：默认值已预填到唯一地址框（跨机部署才需要改）', async () => {
  // 2026-12：地址框只剩 #server-url 一处（配对表单里的 #pair-server 已删除）。
  const { serverUrl } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: fakeTauri(['pair_device'], { paired: false }),
  })

  assert.equal(serverUrl.value, 'http://127.0.0.1:5611')
})

test('配对按钮：未填配对码时置灰，并说明原因', async () => {
  const { buttons } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: fakeTauri(['pair_device'], { paired: false }),
  })

  assert.equal(buttons['pair_device'].btn.disabled, true, '空配对码不得放行')
  assert.match(buttons['pair_device'].reason.textContent, /配对码/)
})

test('配对按钮：填入合法配对码后放开点击', async () => {
  const { buttons, pairCode } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: fakeTauri(['pair_device'], { paired: false }),
  })

  pairCode.value = 'ABC123'
  pairCode.fire('input')
  await flush()

  assert.equal(buttons['pair_device'].btn.disabled, false, '合法输入应放行')
})

test('配对码输入即时归一：小写与连字符自动处理', async () => {
  const { pairCode } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: fakeTauri(['pair_device'], { paired: false }),
  })

  pairCode.value = 'ab12-cd34'
  pairCode.fire('input')
  await flush()

  // 用户看到的就是将要提交的值，避免「看着输对了却被后端拒」
  assert.equal(pairCode.value, 'AB12CD34')
})

test('🔴 配对提交：参数名必须是 serverBaseUrl（Tauri 的 camelCase 映射）', async () => {
  // 传错名字的后果是参数被静默忽略 → 地址永远回落默认值，
  // 跨机部署静默失效且极难查。这里直接断言实际发出的参数。
  let captured = null
  let paired = false
  const { buttons, pairCode, serverUrl, pairName } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: {
      core: {
        invoke: async (cmd, args) => {
          if (cmd === 'list_commands') return ['pair_device', 'unpair_device']
          if (cmd === 'device_status') {
            return { paired, online: false, device_id: paired ? 'dev-new' : null }
          }
          if (cmd === 'pair_device') {
            captured = args
            paired = true
            return { accepted: true, message: '配对成功，执行引擎已启动' }
          }
          return null
        },
      },
    },
  })

  // 🔴 2026-12：配对用的地址取自「服务端连接」的 #server-url（配对表单已无地址框）
  serverUrl.value = '192.168.1.5:9000'
  serverUrl.fire('input')
  pairCode.value = 'ABC123'
  pairName.value = 'my-pc'
  pairCode.fire('input')
  await flush()

  buttons['pair_device'].btn.fire('click')
  await flush()

  assert.ok(captured, '应真的调用了 pair_device')
  assert.equal(captured.code, 'ABC123')
  assert.equal(captured.name, 'my-pc')
  // 🔴 关键：参数名是 camelCase，且地址已归一
  assert.equal(captured.serverBaseUrl, 'http://192.168.1.5:9000')
})

test('配对成功后：界面切到已绑定（表单隐藏、解除配对可见）', async () => {
  let paired = false
  const { buttons, pairingSection, unpairBlock, pairCode, bindingStatus } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: {
      core: {
        invoke: async (cmd) => {
          if (cmd === 'list_commands') return ['pair_device', 'unpair_device']
          if (cmd === 'device_status') {
            return { paired, online: true, device_id: paired ? 'dev-new' : null }
          }
          if (cmd === 'pair_device') {
            paired = true
            return { accepted: true, message: '配对成功，执行引擎已启动' }
          }
          return null
        },
      },
    },
  })

  pairCode.value = 'ABC123'
  pairCode.fire('input')
  await flush()
  buttons['pair_device'].btn.fire('click')
  await flush()

  assert.equal(pairingSection.hidden, true, '配对成功后表单应隐藏')
  assert.equal(unpairBlock.hidden, false, '配对成功后解除配对区块应出现')
  // 🔴 需求2：配对成功只显示成功状态，绝不发生跳转 —— 断言成功文案落在本页
  // （若壳侧又恢复了自动 navigate，基线页 DOM 会被换走，这个断言就失效了）。
  assert.match(
    buttons['pair_device'].reason.textContent,
    /配对成功/,
    '配对成功必须在本页给出成功反馈，而不是把界面带走',
  )
  assert.match(bindingStatus.textContent, /已绑定/, '绑定状态回显应更新为已绑定')
})

test('配对失败：reason 行给出具体原因，且表单仍可见可重试', async () => {
  const { buttons, pairingSection, pairCode } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: {
      core: {
        invoke: async (cmd) => {
          if (cmd === 'list_commands') return ['pair_device']
          if (cmd === 'device_status') return { paired: false, online: false }
          if (cmd === 'pair_device') throw '配对码无效或已过期'
          return null
        },
      },
    },
  })

  pairCode.value = 'ABC123'
  pairCode.fire('input')
  await flush()
  buttons['pair_device'].btn.fire('click')
  await flush()

  assert.match(buttons['pair_device'].reason.textContent, /配对码无效|过期/)
  assert.equal(pairingSection.hidden, false, '失败后表单必须保留，供用户重试')
})

/* ============ 登出能力已移除（2026-11 口径变更） ============ */

test('🔴 界面不再有任何登出入口（绑定即登录，无账号态可退）', async () => {
  // 产品口径变更：桌面端不暴露账号密码，账号会话由壳用设备令牌自动维护。
  // 因此「已登录想退出」这个独立诉求不存在 —— 登出后壳会立刻续回来，
  // 用户点它只会得到「什么都没发生」。想彻底断开用「解除配对」。
  const { doc } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: fakeTauri(['unpair_device', 'sign_out'], {
      paired: true,
      deviceId: 'dev-1',
      online: true,
      signedIn: true,
      userLabel: 'alice',
    }),
  })

  assert.equal(doc.querySelector('#sign-out-row'), null, '不得残留登出行容器')
  assert.equal(doc.querySelector('#sign-in'), null, '不得残留登入卡片')
})

test('🔴 已登录时账号名仍如实展示（只是不再有登出动作）', async () => {
  // 账号信息作为只读事实保留：用户需要确认「以谁的身份在用」。
  // 文案断言落在 deviceBond.test.mjs（纯函数的唯一真源）；
  // 这里只需确认界面上「没有登出入口」—— 已由上个用例覆盖。
  const { doc } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: fakeTauri(['unpair_device'], {
      paired: true,
      deviceId: 'dev-1',
      online: true,
      signedIn: true,
      userLabel: 'alice',
    }),
  })

  assert.equal(doc.querySelector('#sign-out-row'), null, '已登录也不该出现登出入口')
})

test('点击可用按钮但壳内失败：反馈具体原因而不是把异常抛到界面', async () => {
  const { buttons } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: {
      core: {
        invoke: async (cmd) => {
          if (cmd === 'list_commands') return ['open_web_ui']
          throw new Error('壳内业务失败')
        },
      },
    },
  })

  buttons['open_web_ui'].btn.fire('click')
  await flush()
  // 新语义：callResult 把异常转成 ok:false + reason，界面展示**具体原因**，
  // 比过去笼统的「未成功，请重试或升级客户端」更有助于排查。
  assert.match(buttons['open_web_ui'].reason.textContent, /壳内业务失败/)
  assert.match(buttons['open_web_ui'].reason.textContent, /失败/)
})

test('🔴 回归：命令成功但返回 unit（null）时，不得报「未成功」', async () => {
  // 事故现场：unpair_device 的 Rust 签名是 Result<(), String>，成功时返回 null。
  // 旧实现用 `raw === null` 判失败 → 后端日志「已解除配对」与界面「命令未成功」直接矛盾。
  let paired = true
  const { buttons } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: {
      core: {
        invoke: async (cmd) => {
          if (cmd === 'list_commands') {
            return ['open_web_ui', 'unpair_device']
          }
          if (cmd === 'device_status') {
            return { paired, online: false, device_id: 'dev-1' }
          }
          // unpair_device 成功：返回 null（unit）。同时模拟真实副作用 —— 解绑后不再有令牌。
          paired = false
          return null
        },
      },
    },
  })

  assert.equal(buttons['unpair_device'].btn.disabled, false, '已配对时应可点')
  buttons['unpair_device'].btn.fire('click')
  await flush()

  const text = buttons['unpair_device'].reason.textContent
  assert.doesNotMatch(text, /未成功/, `成功返回 null 不得报失败，实际文案：${text}`)
  assert.match(text, /已解除配对/, '应给出解绑成功的明确反馈')
  // 解绑成功后状态卡会刷新：按钮随之置灰，且整个绑定区块应被隐藏（未配对了）
  assert.equal(buttons['unpair_device'].btn.disabled, true)
})

/* ============ 2026-12 第二轮流程调整（三条需求的回归护栏） ============ */

test('🔴 第二轮需求1：地址是配对表单首项，且不再有独立地址面板', async () => {
  const { doc, serverUrl } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: fakeTauri(['pair_device'], { paired: false }),
  })

  // 旧的独立面板与重复地址框都必须彻底消失
  assert.equal(doc.querySelector('#server-config'), null, '独立的 #server-config 面板必须移除')
  assert.equal(doc.querySelector('#pair-server'), null, '重复的 #pair-server 地址框必须移除')
  assert.ok(serverUrl, '唯一的地址框 #server-url 必须存在')

  // 全页只允许一个地址输入框
  const html = await readFile(INDEX_HTML, 'utf8')
  const urlInputs = [...html.matchAll(/inputmode="url"/g)]
  assert.equal(urlInputs.length, 1, `服务端地址输入框应只有 1 个，实际 ${urlInputs.length} 个`)

  // 面板顺序：运行状态 → 设备配对 → 操作（不再有独立的服务端连接面板）
  const pairingStart = html.indexOf('id="pairing"')
  const actionsStart = html.indexOf('id="actions"')
  assert.ok(pairingStart > 0 && actionsStart > 0, '配对面板与操作面板都必须存在')
  assert.ok(actionsStart > pairingStart, '「操作」面板必须在配对表单之后')
})

test('🔴 第二轮需求1：地址排在配对码之前（配对表单第一项）', async () => {
  const html = await readFile(INDEX_HTML, 'utf8')
  const pairingStart = html.indexOf('id="pairing"')
  const pairingEnd = html.indexOf('</section>', pairingStart)
  const pairingHtml = html.slice(pairingStart, pairingEnd)

  const urlIdx = pairingHtml.indexOf('id="server-url"')
  const codeIdx = pairingHtml.indexOf('id="pair-code"')
  assert.ok(urlIdx > 0, '地址框必须在配对面板内')
  assert.ok(urlIdx < codeIdx, '🔴 地址必须是配对表单的第一项（排在配对码之前）')
})

test('🔴 第二轮需求3：不再有「保存配置」按钮，也没有任何保存弹窗', async () => {
  let confirmCalls = 0
  const { buttons, serverUrl, pairCode } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    confirmImpl: () => {
      confirmCalls += 1
      return true
    },
    tauri: {
      core: {
        invoke: async (cmd) => {
          if (cmd === 'list_commands') return ['pair_device', 'open_web_ui']
          if (cmd === 'device_status') return { paired: false, online: false }
          if (cmd === 'pair_device') return { accepted: true, message: '配对成功' }
          return null
        },
      },
    },
  })

  assert.equal(
    buttons['set_server_base_url'],
    undefined,
    '🔴 「保存配置」按钮必须彻底移除：地址随配对保存，不存在单独的保存动作',
  )
  // 走一遍完整配对流程，确认全程无 confirm
  serverUrl.value = 'http://127.0.0.1:5611'
  serverUrl.fire('input')
  pairCode.value = 'ABC123'
  pairCode.fire('input')
  await flush()
  buttons['pair_device'].btn.fire('click')
  await flush()
  assert.equal(confirmCalls, 0, '🔴 配对（含保存地址）全程不得弹出任何确认框')
})

test('🔴 第二轮需求2：已配对时地址锁定，未配对/解绑后可编辑', async () => {
  // 三态闭环：已配对 → 锁定；解除配对 → 解锁。
  let paired = true
  const { buttons, serverUrl } = await loadBaseline({
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'ok' }) }),
    tauri: {
      core: {
        invoke: async (cmd) => {
          if (cmd === 'list_commands') return ['pair_device', 'unpair_device']
          if (cmd === 'device_status') {
            return {
              paired,
              online: false,
              device_id: paired ? 'dev-1' : null,
              server_base_url: 'http://127.0.0.1:5611',
            }
          }
          paired = false
          return null
        },
      },
    },
  })

  assert.equal(serverUrl.disabled, true, '已配对时地址必须锁定')
  buttons['unpair_device'].btn.fire('click')
  await flush()
  assert.equal(serverUrl.disabled, false, '解绑后地址必须重新可编辑')
})
