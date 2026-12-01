'use strict';

const {test} = require('node:test');
const assert = require('node:assert/strict');
const {EventEmitter} = require('node:events');
const {createDecipheriv} = require('node:crypto');
const {WebSocketServer} = require('ws');
const register = require('../src/vscp-ws1');

const protocol = 'ws1';
const key = '00112233445566778899AABBCCDDEEFF';
const sid = '0102030405060708090A0B0C0D0E0F10';
const guid = '00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:01';

function harness(url, filter, vscpkey = key) {
  const types = {};
  const server = {url, timeout: 500, retry: 40,
    credentials: {username: 'user', password: 'pass', vscpkey}};
  const RED = {nodes: {
    registerType(name, ctor, options) { types[name] = {ctor, options}; },
    getNode(id) { return id === 'server' ? server : null; },
    createNode(node) {
      const emitter = new EventEmitter();
      node.on = emitter.on.bind(emitter);
      node.emit = emitter.emit.bind(emitter);
      node.messages = [];
      node.errors = [];
      node.states = [];
      node.send = msg => node.messages.push(msg);
      node.error = err => node.errors.push(err);
      node.status = status => node.states.push(status.text);
    }
  }};
  register(RED);
  const input = new types[`vscp-${protocol}-in`].ctor({server: 'server', filter});
  const output = new types[`vscp-${protocol}-out`].ctor({server: 'server'});
  return {types, input, output};
}

function waitFor(predicate) {
  return new Promise((resolve, reject) => {
    const deadline = Date.now() + 3000;
    function check() {
      if (predicate()) resolve();
      else if (Date.now() > deadline) reject(new Error('Timed out waiting for condition'));
      else setTimeout(check, 10);
    }
    check();
  });
}

function closeNode(node) {
  return new Promise((resolve, reject) => node.emit('close', false, err => err ? reject(err) : resolve()));
}

function send(node, payload) {
  return new Promise((resolve, reject) => node.emit('input', {payload}, () => {}, err => err ? reject(err) : resolve()));
}

test('authenticates, filters, receives, sends, reconnects and closes', async () => {
  const server = new WebSocketServer({port: 0});
  await new Promise(resolve => server.once('listening', resolve));
  const received = [];
  const commands = [];
  let connections = 0;
  server.on('connection', socket => {
    connections++;
    socket.send(`+;AUTH0;${sid}`);
    socket.on('message', data => {
      const frame = data.toString();
      const parts = frame.split(';');
      commands.push(frame);
      if (parts[1] === 'AUTH') {
        const decipher = createDecipheriv('aes-128-cbc', Buffer.from(key, 'hex'), Buffer.from(parts[2], 'hex'));
        decipher.setAutoPadding(false);
        const text = Buffer.concat([decipher.update(Buffer.from(parts[3], 'hex')), decipher.final()])
          .toString().replace(/\0+$/, '');
        assert.equal(text, 'user:pass');
        socket.send('+;AUTH1;1;;;;;;;;');
      } else if (parts[1] === 'SF') {
        socket.send('+;SF');
      } else if (parts[1] === 'OPEN') {
        socket.send(`E;0,10,6,0,,0,${guid},1,2`);
        socket.send('+;OPEN');
      } else if (parts[0] === 'E') {
        received.push(frame);
        socket.send(received.length === 2 ? '-;EVENT;7;Denied' : '+;EVENT');
      }
    });
  });
  const url = `ws://127.0.0.1:${server.address().port}/${protocol}`;
  const {types, input, output} = harness(url, '{"filterClass":10,"maskClass":65535}');
  try {
    assert.equal(types[`vscp-${protocol}-server`].options.credentials.vscpkey.type, 'password');
    await waitFor(() => input.states.includes('connected') && output.states.includes('connected'));
    assert.ok(commands.some(command => command.startsWith('C;SF;0,10,0,')));
    await waitFor(() => input.messages.length > 0);
    assert.equal(input.messages[0].payload.class, 10);
    assert.deepEqual(input.messages[0].payload.data, [1, 2]);
    assert.equal(typeof input.messages[0].payload.timestamp_ns, 'string');
    await send(output, {vscpclass: 30, vscptype: 5, guid, data: [1, 2]});
    assert.match(received[0], /^E;0,30,5,/);
    await assert.rejects(send(output, {vscpclass: 30, vscptype: 5}), /Denied/);
    await assert.rejects(send(output, {}), /class and type/);
    await assert.rejects(send(output, {vscpclass: 30, vscptype: 5, data: [256]}), /Invalid VSCP event fields/);
    // A JSON string with a numeric timestamp_ns keeps its precision
    await send(output, '{"class":30,"type":5,"timestamp_ns":1796083200123456789}');
    assert.match(received[2], /,0x18ecf8278a67cd15,/);
    for (const socket of server.clients) socket.terminate();
    await waitFor(() => connections >= 4 && input.states.filter(s => s === 'connected').length >= 2 &&
      output.states.filter(s => s === 'connected').length >= 2);
  } finally {
    await Promise.all([closeNode(input), closeNode(output)]);
    await new Promise(resolve => server.close(resolve));
  }
});

test('missing configuration rejects sends and can close', async () => {
  const types = {};
  const RED = {nodes: {
    registerType(name, ctor) { types[name] = ctor; },
    getNode() { return null; },
    createNode(node) {
      const emitter = new EventEmitter();
      node.on = emitter.on.bind(emitter);
      node.emit = emitter.emit.bind(emitter);
      node.status = () => {};
      node.error = () => {};
    }
  }};
  register(RED);
  const output = new types[`vscp-${protocol}-out`]({});
  await assert.rejects(send(output, {}), /not configured/);
  await closeNode(output);
});

test('rejects a malformed key before connecting', async () => {
  const {input, output} = harness('ws://127.0.0.1:8884/ws1', '', '0011zz');
  await assert.rejects(send(output, {vscpclass: 1, vscptype: 1}), /32 hexadecimal/);
  assert.match(String(input.errors[0]), /32 hexadecimal/);
  await Promise.all([closeNode(input), closeNode(output)]);
});
