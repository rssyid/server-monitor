'use strict';

const crypto = require('crypto');
const path = require('path');
const readline = require('readline');
const { hashPassword } = require('../lib/auth');
const { loadEnv, upsertEnvVars } = require('../lib/env');

function parseArgs(argv) {
  const opts = {
    username: '',
    passwordStdin: false,
    rotateSecret: false,
    disableTotp: false,
    envPath: path.join(__dirname, '..', '.env'),
    dataDir: path.join(__dirname, '..', 'data'),
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--username' && argv[i + 1]) {
      opts.username = argv[i + 1].trim();
      i += 1;
    } else if (arg === '--password-stdin') {
      opts.passwordStdin = true;
    } else if (arg === '--rotate-secret') {
      opts.rotateSecret = true;
    } else if (arg === '--disable-totp') {
      opts.disableTotp = true;
    } else if (arg === '--env' && argv[i + 1]) {
      opts.envPath = path.resolve(argv[i + 1]);
      i += 1;
    } else if (arg === '--data-dir' && argv[i + 1]) {
      opts.dataDir = path.resolve(argv[i + 1]);
      i += 1;
    }
  }
  return opts;
}

function promptLine(question) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    rl.question(question, (answer) => {
      rl.close();
      resolve(answer);
    });
  });
}

function promptPassword(question) {
  return new Promise((resolve, reject) => {
    const stdin = process.stdin;
    const stdout = process.stdout;
    if (!stdin.isTTY) {
      reject(new Error('Interactive password prompt requires a TTY. Use --password-stdin in non-interactive shells.'));
      return;
    }
    stdout.write(question);
    let value = '';
    const wasRaw = stdin.isRaw;
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');

    const onData = (ch) => {
      for (const c of ch) {
        if (c === '\r' || c === '\n') {
          stdin.removeListener('data', onData);
          stdin.setRawMode(Boolean(wasRaw));
          stdin.pause();
          stdout.write('\n');
          resolve(value);
          return;
        }
        if (c === '\u0003') {
          stdin.removeListener('data', onData);
          stdin.setRawMode(Boolean(wasRaw));
          stdin.pause();
          stdout.write('\n');
          reject(new Error('Aborted.'));
          return;
        }
        if (c === '\u007f' || c === '\b') {
          value = value.slice(0, -1);
          continue;
        }
        value += c;
      }
    };
    stdin.on('data', onData);
  });
}

function readStdin() {
  return new Promise((resolve) => {
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => { data += chunk; });
    process.stdin.on('end', () => resolve(data.replace(/\r?\n$/, '')));
  });
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.disableTotp) {
    const { createStore } = require('../lib/store');
    const store = createStore(opts.dataDir, {});
    const cfg = store.readConfig();
    cfg.security = cfg.security || {};
    cfg.security.totp = { enabled: false, secretEnc: '', recoveryHashes: [], enabledAt: null, lastUsedStep: null };
    store.writeConfig(cfg);
    store.writeAudit({
      actor: 'cli',
      ip: 'local-ssh',
      action: 'security.totp_disable',
      target: 'totp',
      status: 'ok',
      detail: 'Disabled via setup-auth --disable-totp',
    });
    console.log(`TOTP 2FA disabled in ${store.configFile}`);
    console.log('Restart server-monitor to complete emergency recovery.');
    return;
  }

  const existing = loadEnv(opts.envPath, {});

  let username = opts.username;
  if (!username) {
    const defUser = existing.ADMIN_USERNAME || 'admin';
    if (opts.passwordStdin) {
      username = defUser;
    } else {
      const answer = (await promptLine(`Admin username [${defUser}]: `)).trim();
      username = answer || defUser;
    }
  }
  if (!/^[a-zA-Z0-9._-]{2,48}$/.test(username)) {
    throw new Error('Username must be 2-48 characters (letters, digits, dot, underscore, hyphen).');
  }

  let password;
  if (opts.passwordStdin) {
    password = await readStdin();
  } else {
    password = await promptPassword('Admin password (min 8 chars, 12+ recommended): ');
    const confirm = await promptPassword('Confirm password: ');
    if (password !== confirm) {
      throw new Error('Passwords do not match.');
    }
  }

  if (password.length < 8) {
    throw new Error('Password must be at least 8 characters long.');
  }
  if (password.length < 10) {
    console.warn('Warning: password is shorter than 10 characters. Consider using 12+ characters.');
  }

  const updates = {
    ADMIN_USERNAME: username,
    ADMIN_PASSWORD_HASH: hashPassword(password),
  };

  if (!existing.SESSION_SECRET || opts.rotateSecret) {
    updates.SESSION_SECRET = crypto.randomBytes(32).toString('hex');
  }
  if (!existing.COOKIE_SECURE) {
    updates.COOKIE_SECURE = 'auto';
  }

  upsertEnvVars(opts.envPath, updates);
  console.log(`Saved auth settings for "${username}" to ${opts.envPath}`);
  console.log('Next: restart the process (for example: pm2 restart server-monitor, or npm start).');
}

main().catch((err) => {
  console.error(`Error: ${err.message}`);
  process.exit(1);
});
