/**
 * `dev-backend.mjs` 单元测试（node --test，零依赖）。
 *
 * 这些断言钉住的是**排障口径**：dev 页显示「服务端不可达」这句话时，
 * 反代上游必须真的指向壳所连的那台服务端 —— 否则界面会把配置错误伪装成服务端故障。
 */

import assert from 'node:assert/strict'
import { promises as fs } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { after, before, describe, it } from 'node:test'

import {
  BackendArgError,
  DEFAULT_BACKEND_ORIGIN,
  PROFILE_DIR_NAME,
  PROFILE_FILE_NAME,
  profileFilePath,
  readProfileBaseUrl,
  resolveBackendOrigin,
} from '../dev-backend.mjs'

/** 临时档案目录（每个用例自行覆盖 profile.json 内容） */
let tmpDir

before(async () => {
  tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'hd-dev-backend-'))
})

after(async () => {
  await fs.rm(tmpDir, { recursive: true, force: true })
})

/** 写一份档案并返回其路径；`body` 为 `null` 表示故意不写文件 */
async function writeProfile(name, body) {
  const file = path.join(tmpDir, `${name}.json`)
  if (body === null) return file
  const text = typeof body === 'string' ? body : JSON.stringify(body)
  await fs.writeFile(file, text, 'utf8')
  return file
}

describe('① --backend 显式参数优先级最高', () => {
  it('原样采用（不被档案覆盖）', async () => {
    const profile = await writeProfile('arg-wins', { server_base_url: 'http://10.0.0.9:5611', ws_url: 'ws://x' })
    const r = resolveBackendOrigin({ argv: ['node', 'dev', '--backend', 'http://192.168.200.97:5611'], profilePath: profile })
    assert.equal(r.origin, 'http://192.168.200.97:5611')
    assert.equal(r.source, 'arg')
    assert.equal(r.note, null)
  })

  it('支持 --backend=<url> 等号写法', () => {
    const r = resolveBackendOrigin({ argv: ['node', 'dev', '--backend=http://1.2.3.4:5611'], profilePath: null })
    assert.equal(r.origin, 'http://1.2.3.4:5611')
    assert.equal(r.source, 'arg')
  })

  it('尾部斜杠被归一掉', () => {
    const r = resolveBackendOrigin({ argv: ['--backend', 'http://h:5611/'], profilePath: null })
    assert.equal(r.origin, 'http://h:5611')
  })

  it('子路径（反代挂载）必须保留，否则拼出的 /healthz 打不到真后端', () => {
    const r = resolveBackendOrigin({ argv: ['--backend', 'http://h:5611/harness/'], profilePath: null })
    assert.equal(r.origin, 'http://h:5611/harness')
  })

  it('紧跟 flag 却没有取值 → 硬失败（绝不静默当作没传）', () => {
    assert.throws(() => resolveBackendOrigin({ argv: ['--backend'], profilePath: null }), BackendArgError)
  })

  it('ws:// 等非 http(s) scheme → 硬失败', () => {
    assert.throws(() => resolveBackendOrigin({ argv: ['--backend', 'ws://h:5611'], profilePath: null }), BackendArgError)
  })

  it('空串取值 → 硬失败', () => {
    assert.throws(() => resolveBackendOrigin({ argv: ['--backend', ''], profilePath: null }), BackendArgError)
  })

  it('完全非法的取自 URL → 硬失败', () => {
    assert.throws(() => resolveBackendOrigin({ argv: ['--backend', 'not a url'], profilePath: null }), BackendArgError)
  })
})

describe('② 无参数时跟随壳内已保存的 server_base_url', () => {
  it('取档案里的值（这正是「关掉假 502」的核心断言）', async () => {
    const profile = await writeProfile('follow', {
      server_base_url: 'http://192.168.200.97:5611',
      ws_url: 'ws://192.168.200.97:5611/api/v1/devices/ws',
      device_id: 'dev-1',
    })
    const r = resolveBackendOrigin({ argv: ['node', 'dev'], profilePath: profile })
    assert.equal(r.origin, 'http://192.168.200.97:5611')
    assert.equal(r.source, 'profile')
    assert.equal(r.note, null)
  })

  it('档案值的尾部斜杠被归一（否则会拼出 //healthz）', async () => {
    const profile = await writeProfile('slash', { server_base_url: 'http://h:5611/', ws_url: 'ws://x' })
    const r = resolveBackendOrigin({ argv: [], profilePath: profile })
    assert.equal(r.origin, 'http://h:5611')
    assert.equal(r.source, 'profile')
  })

  it('https 服务端同样可用', async () => {
    const profile = await writeProfile('tls', { server_base_url: 'https://h.example:8443', ws_url: 'wss://x' })
    const r = resolveBackendOrigin({ argv: [], profilePath: profile })
    assert.equal(r.origin, 'https://h.example:8443')
    assert.equal(r.source, 'profile')
  })

  it('Windows 上被记事本写过 BOM 的档案仍能解析', async () => {
    const profile = await writeProfile(
      'bom',
      '\uFEFF' + JSON.stringify({ server_base_url: 'http://192.168.200.97:5611', ws_url: 'ws://x' }),
    )
    const r = resolveBackendOrigin({ argv: [], profilePath: profile })
    assert.equal(r.origin, 'http://192.168.200.97:5611')
    assert.equal(r.source, 'profile')
  })
})

describe('③ 降级路径：一律回退默认址，但必须说清原因', () => {
  const cases = [
    ['档案不存在（从未配对）', null, /不存在/],
    ['档案不是合法 JSON', '{"server_base_url": "http://h:5611",', /不是合法 JSON/],
    ['顶层不是对象', '[]', /结构异常/],
    ['缺 server_base_url（只写了 ws_url）', { ws_url: 'ws://h:5611/api/v1/devices/ws' }, /没有 server_base_url/],
    ['server_base_url 为空串', { server_base_url: '   ', ws_url: 'ws://x' }, /没有 server_base_url/],
    ['server_base_url 是数字（类型不对）', { server_base_url: 5611 }, /没有 server_base_url/],
    ['server_base_url 用 ws:// 协议', { server_base_url: 'ws://h:5611' }, /非法/],
    ['server_base_url 不是 URL', { server_base_url: '192.168.200.97:5611' }, /非法/],
  ]

  for (const [idx, [label, body, noteRe]] of cases.entries()) {
    it(label, async () => {
      const profile = await writeProfile(`fallback-${idx}`, body)
      const r = resolveBackendOrigin({ argv: [], profilePath: profile })
      assert.equal(r.origin, DEFAULT_BACKEND_ORIGIN)
      assert.equal(r.source, 'default')
      assert.match(r.note, noteRe)
    })
  }

  it('定位不到档案目录 → 默认址 + 明确原因', () => {
    const r = resolveBackendOrigin({ argv: [], profilePath: null })
    assert.equal(r.origin, DEFAULT_BACKEND_ORIGIN)
    assert.equal(r.source, 'default')
    assert.match(r.note, /无法定位/)
  })

  it('默认址必须与 hd-host 的 default_http_url() 同值', () => {
    assert.equal(DEFAULT_BACKEND_ORIGIN, 'http://127.0.0.1:5611')
  })

  it('任何分支返回的上游都非空且可拼接 /healthz', () => {
    for (const r of [
      resolveBackendOrigin({ argv: ['--backend', 'http://h:5611'], profilePath: null }),
      resolveBackendOrigin({ argv: [], profilePath: null }),
    ]) {
      assert.ok(r.origin.length > 0)
      assert.match(r.origin, /^https?:\/\//)
      assert.ok(!r.origin.endsWith('/'), '尾部不能有斜杠，否则拼出 //healthz')
    }
  })
})

describe('④ 档案路径推导与 Rust dirs::config_dir() 对齐', () => {
  it('Windows = %APPDATA%\\harness_desktop\\profile.json', () => {
    const p = profileFilePath({ env: { APPDATA: 'C:\\Users\\u\\AppData\\Roaming' }, platform: 'win32' })
    assert.equal(p, path.join('C:\\Users\\u\\AppData\\Roaming', PROFILE_DIR_NAME, PROFILE_FILE_NAME))
  })

  it('macOS = ~/Library/Application Support/harness_desktop/profile.json', () => {
    const p = profileFilePath({ env: {}, platform: 'darwin', homedir: '/Users/u' })
    assert.equal(p, path.join('/Users/u', 'Library', 'Application Support', PROFILE_DIR_NAME, PROFILE_FILE_NAME))
  })

  it('Linux 优先 $XDG_CONFIG_HOME', () => {
    const p = profileFilePath({ env: { XDG_CONFIG_HOME: '/cfg' }, platform: 'linux', homedir: '/home/u' })
    assert.equal(p, path.join('/cfg', PROFILE_DIR_NAME, PROFILE_FILE_NAME))
  })

  it('Linux 无 XDG 时回落 ~/.config', () => {
    const p = profileFilePath({ env: {}, platform: 'linux', homedir: '/home/u' })
    assert.equal(p, path.join('/home/u', '.config', PROFILE_DIR_NAME, PROFILE_FILE_NAME))
  })

  it('缺 %APPDATA% 时返回 null —— 绝不猜一个可能巧合存在的路径', () => {
    assert.equal(profileFilePath({ env: {}, platform: 'win32' }), null)
  })

  it('传入 env/platform/homedir 时自动推导路径（不必显式给 profilePath）', async () => {
    const cfgDir = path.join(tmpDir, 'cfg-root')
    await fs.mkdir(path.join(cfgDir, PROFILE_DIR_NAME), { recursive: true })
    await fs.writeFile(
      path.join(cfgDir, PROFILE_DIR_NAME, PROFILE_FILE_NAME),
      JSON.stringify({ server_base_url: 'http://192.168.200.97:5611', ws_url: 'ws://x' }),
      'utf8',
    )
    const r = resolveBackendOrigin({ argv: [], env: { XDG_CONFIG_HOME: cfgDir }, platform: 'linux', homedir: '/home/u' })
    assert.equal(r.origin, 'http://192.168.200.97:5611')
    assert.equal(r.source, 'profile')
  })
})

describe('⑤ readProfileBaseUrl 不抛异常（反代失败不能把 dev server 打挂）', () => {
  it('指向一个目录而非文件时降级为 note', async () => {
    const dir = path.join(tmpDir, 'a-directory')
    await fs.mkdir(dir, { recursive: true })
    const r = readProfileBaseUrl(dir)
    assert.equal(r.baseUrl, null)
    assert.match(r.note, /读取配对档案失败/)
  })
})
