#!/usr/bin/env node
// Zero-dependency Node ESM stdio MCP server for the fleet-inbox CLI.
// Exposes compact 7-tool contract (<1800 chars total schema) forwarding to `fleet-inbox --json`.

import { execFile } from 'node:child_process'
import { existsSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const PROTOCOL = '2024-11-05'
const SERVER_INFO = { name: 'fleet-inbox', version: '0.1.0' }
const TIMEOUT_MS = Number(process.env.FLEET_INBOX_MCP_TIMEOUT_MS || 20000)
const MAX_RESULT_CHARS = 24000

function resolveCliPath () {
  if (process.env.FLEET_INBOX_CLI) return process.env.FLEET_INBOX_CLI
  const here = dirname(fileURLToPath(import.meta.url))
  const repoBin = resolve(here, '..', 'bin', 'fleet-inbox')
  if (existsSync(repoBin)) return repoBin
  return 'fleet-inbox'
}

const CLI_BIN = resolveCliPath()

function runCli (args) {
  return new Promise((resolvePromise) => {
    // Pin DB + transport so MCP tools cannot split-brain between a spooled send
    // and SQLite reads when ambient socket configuration is stale.
    const full = [...args]
    if (process.env.FLEET_INBOX_DB && !full.includes('--db')) {
      full.push('--db', process.env.FLEET_INBOX_DB)
    }
    if (!full.includes('--transport')) {
      full.push('--transport', (process.env.FLEET_INBOX_TRANSPORT || 'sqlite').trim() || 'sqlite')
    }
    full.push('--json')
    const child = execFile(
      CLI_BIN,
      full,
      { timeout: TIMEOUT_MS, maxBuffer: 4 * 1024 * 1024, env: process.env },
      (err, stdout, stderr) => {
        const out = String(stdout || '').trim()
        let parsed = null
        if (out) {
          const lastLine = out.split('\n').pop()
          try { parsed = JSON.parse(lastLine) } catch { parsed = null }
        }
        if (parsed && typeof parsed === 'object') {
          resolvePromise(parsed)
          return
        }
        resolvePromise({
          v: 1,
          ok: false,
          code: 'ERR_CLI_BRIDGE',
          error: (stderr || (err && err.message) || out || 'fleet-inbox returned non-JSON').trim().slice(0, 600),
        })
      },
    )
    child.stdin.end()
  })
}

function pushOpt (args, flag, val) {
  if (val !== undefined && val !== null && val !== '') args.push(flag, String(val))
}

function trimPayload (obj) {
  const s = JSON.stringify(obj)
  if (s.length <= MAX_RESULT_CHARS) return s
  return JSON.stringify({
    v: 1,
    ok: Boolean(obj.ok),
    truncated: true,
    chars_total: s.length,
    head: s.slice(0, MAX_RESULT_CHARS),
  })
}

const TOOLS = [
  {
    name: 'inbox_send',
    description: 'Send a durable envelope.',
    inputSchema: {
      type: 'object',
      required: ['to', 'summary'],
      properties: {
        to: { type: 'string' },
        summary: { type: 'string' },
        from: { type: 'string' },
        kind: { type: 'string' },
        priority: { type: 'integer' },
        body: { type: 'string' },
        thread_id: { type: 'string' },
        idempotency_key: { type: 'string' },
      },
    },
    async call (a = {}) {
      const args = ['send', '--to', String(a.to || ''), '--summary', String(a.summary || '')]
      pushOpt(args, '--from', a.from)
      pushOpt(args, '--kind', a.kind)
      pushOpt(args, '--priority', a.priority)
      pushOpt(args, '--body', a.body)
      pushOpt(args, '--thread', a.thread_id)
      pushOpt(args, '--idempotency-key', a.idempotency_key)
      return runCli(args)
    },
  },
  {
    name: 'inbox_poll',
    description: 'Peek without leasing.',
    inputSchema: {
      type: 'object',
      required: ['to'],
      properties: {
        to: { type: 'string' },
        priority_max: { type: 'integer' },
        kind: { type: 'string' },
        limit: { type: 'integer' },
      },
    },
    async call (a = {}) {
      const args = ['poll', '--to', String(a.to || '')]
      pushOpt(args, '--priority-max', a.priority_max)
      pushOpt(args, '--kind', a.kind)
      pushOpt(args, '--limit', a.limit)
      return runCli(args)
    },
  },
  {
    name: 'inbox_claim',
    description: 'Lease the next eligible message.',
    inputSchema: {
      type: 'object',
      required: ['to', 'actor'],
      properties: {
        to: { type: 'string' },
        actor: { type: 'string' },
        lease_ttl_s: { type: 'integer' },
        priority_max: { type: 'integer' },
      },
    },
    async call (a = {}) {
      const args = ['claim', '--to', String(a.to || ''), '--actor', String(a.actor || '')]
      pushOpt(args, '--lease-ttl', a.lease_ttl_s)
      pushOpt(args, '--priority-max', a.priority_max)
      return runCli(args)
    },
  },
  {
    name: 'inbox_ack',
    description: 'Acknowledge a leased message.',
    inputSchema: {
      type: 'object',
      required: ['id', 'fence'],
      properties: {
        id: { type: 'string' },
        fence: { type: 'integer' },
        actor: { type: 'string' },
        note: { type: 'string' },
      },
    },
    async call (a = {}) {
      const args = ['ack', '--id', String(a.id || '')]
      pushOpt(args, '--fence', a.fence)
      pushOpt(args, '--actor', a.actor)
      pushOpt(args, '--note', a.note)
      return runCli(args)
    },
  },
  {
    name: 'inbox_done',
    description: 'Finish a leased message.',
    inputSchema: {
      type: 'object',
      required: ['id', 'fence'],
      properties: {
        id: { type: 'string' },
        fence: { type: 'integer' },
        summary: { type: 'string' },
        verdict: { type: 'string' },
        evidence_sha: { type: 'string' },
      },
    },
    async call (a = {}) {
      const args = ['done', '--id', String(a.id || '')]
      pushOpt(args, '--fence', a.fence)
      pushOpt(args, '--summary', a.summary)
      pushOpt(args, '--verdict', a.verdict)
      pushOpt(args, '--evidence-sha', a.evidence_sha)
      return runCli(args)
    },
  },
  {
    name: 'inbox_nack',
    description: 'Retry or dead-letter a message.',
    inputSchema: {
      type: 'object',
      required: ['id', 'fence'],
      properties: {
        id: { type: 'string' },
        fence: { type: 'integer' },
        reason: { type: 'string' },
        dead_letter: { type: 'boolean' },
      },
    },
    async call (a = {}) {
      const args = ['nack', '--id', String(a.id || '')]
      pushOpt(args, '--fence', a.fence)
      pushOpt(args, '--reason', a.reason)
      if (a.dead_letter) args.push('--dead-letter')
      return runCli(args)
    },
  },
  {
    name: 'inbox_status',
    description: 'Read queue or DLQ status.',
    inputSchema: {
      type: 'object',
      properties: {
        to: { type: 'string' },
        dlq: { type: 'boolean' },
      },
    },
    async call (a = {}) {
      const args = ['status']
      pushOpt(args, '--to', a.to)
      if (a.dlq) args.push('--dlq')
      return runCli(args)
    },
  },
]

const TOOL_LIST = TOOLS.map(({ name, description, inputSchema }) => ({ name, description, inputSchema }))

function send (msg) { process.stdout.write(JSON.stringify(msg) + '\n') }
function reply (id, result) { send({ jsonrpc: '2.0', id, result }) }
function fail (id, code, message) { send({ jsonrpc: '2.0', id, error: { code, message } }) }

let buf = ''
let chain = Promise.resolve()
let pending = 0
let stdinEnded = false
process.stdin.setEncoding('utf8')
process.stdin.on('data', (chunk) => {
  buf += chunk
  let i
  while ((i = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, i).trim()
    buf = buf.slice(i + 1)
    if (!line) continue
    let msg
    try { msg = JSON.parse(line) } catch { continue }
    enqueue(msg)
  }
})

function maybeExit () {
  if (!stdinEnded || pending > 0) return
  process.stdout.write('', () => process.exit(0))
}
process.stdin.on('end', () => { stdinEnded = true; maybeExit() })

function enqueue (msg) {
  pending++
  chain = chain.then(async () => {
    try { await dispatch(msg) } finally { pending--; maybeExit() }
  })
}

async function dispatch (msg) {
  const { id, method, params } = msg
  if (method === 'initialize') {
    return reply(id, {
      protocolVersion: PROTOCOL,
      capabilities: { tools: {} },
      serverInfo: SERVER_INFO,
    })
  }
  if (method === 'notifications/initialized' || method === 'initialized') return
  if (method === 'ping') return reply(id, {})
  if (method === 'tools/list') {
    return reply(id, { tools: TOOL_LIST })
  }
  if (method === 'tools/call') {
    const tool = TOOLS.find(t => t.name === params?.name)
    if (!tool) return fail(id, -32602, `unknown tool: ${params?.name}`)
    try {
      const out = await tool.call(params.arguments || {})
      return reply(id, {
        content: [{ type: 'text', text: trimPayload(out) }],
        isError: out.ok === false,
      })
    } catch (e) {
      return fail(id, -32603, String((e && e.message) || e))
    }
  }
  if (id !== undefined) return fail(id, -32601, `method not found: ${method}`)
}
