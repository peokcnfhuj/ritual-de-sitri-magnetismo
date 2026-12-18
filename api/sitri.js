// Contas do site Ritual de Sitri — cadastro com autorização do 1º usuário (admin),
// progresso de leitura por pessoa. Senha scrypt, sessão HMAC (cookie httpOnly + Bearer).
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const SECRET = process.env.SITRI_AUTH_SECRET || process.env.AUTH_SECRET || '';
const useBlob = !!process.env.BLOB_READ_WRITE_TOKEN;
const PREFIX = 'sitri/users/';
const DATA_DIR = process.env.SITRI_DATA_DIR || '/tmp/sitri-data';
const ORIGENS = ['https://ritual-de-sitri-magnetismo.vercel.app'];

function chave(email) {
  return PREFIX + crypto.createHash('sha256').update(email).digest('hex') + '.json';
}
async function lerUsuario(email) {
  const k = chave(email);
  if (useBlob) {
    const { get } = require('@vercel/blob');
    try {
      const r = await get(k, { access: 'private' });
      if (!r || r.statusCode !== 200) return null;
      return JSON.parse(await new Response(r.stream).text());
    } catch (e) { return null; }
  }
  try { return JSON.parse(fs.readFileSync(path.join(DATA_DIR, k), 'utf8')); }
  catch (e) { return null; }
}
async function gravarUsuario(u) {
  const k = chave(u.email);
  const body = JSON.stringify(u);
  if (useBlob) {
    const { put } = require('@vercel/blob');
    await put(k, body, { access: 'private', addRandomSuffix: false, allowOverwrite: true, contentType: 'application/json' });
    return;
  }
  fs.mkdirSync(path.join(DATA_DIR, PREFIX), { recursive: true });
  fs.writeFileSync(path.join(DATA_DIR, k), body);
}
async function listarUsuarios() {
  if (useBlob) {
    const { list, get } = require('@vercel/blob');
    const { blobs } = await list({ prefix: PREFIX, limit: 1000 });
    const out = [];
    for (const b of blobs) {
      try {
        const r = await get(b.pathname, { access: 'private' });
        if (r && r.statusCode === 200) out.push(JSON.parse(await new Response(r.stream).text()));
      } catch (e) {}
    }
    return out;
  }
  const dir = path.join(DATA_DIR, PREFIX);
  try {
    return fs.readdirSync(dir).filter(f => f.endsWith('.json'))
      .map(f => JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')));
  } catch (e) { return []; }
}

function hashSenha(senha, salt) {
  return crypto.scryptSync(senha, salt, 64).toString('hex');
}
function senhaConfere(senha, u) {
  const h = Buffer.from(hashSenha(senha, u.salt), 'hex');
  const esperado = Buffer.from(u.senhaHash, 'hex');
  return h.length === esperado.length && crypto.timingSafeEqual(h, esperado);
}
function fazerToken(email) {
  const payload = Buffer.from(JSON.stringify({ email, exp: Date.now() + 30 * 24 * 3600 * 1000 })).toString('base64url');
  const sig = crypto.createHmac('sha256', SECRET).update(payload).digest('base64url');
  return payload + '.' + sig;
}
function verificarToken(token) {
  if (!token || !SECRET) return null;
  const partes = token.split('.');
  if (partes.length !== 2) return null;
  const [payload, sig] = partes;
  const esperado = crypto.createHmac('sha256', SECRET).update(payload).digest('base64url');
  const a = Buffer.from(sig), b = Buffer.from(esperado);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const dados = JSON.parse(Buffer.from(payload, 'base64url').toString());
    if (!dados.email || dados.exp < Date.now()) return null;
    return dados.email;
  } catch (e) { return null; }
}
function emailDaSessao(req) {
  const h = req.headers.authorization || '';
  if (h.startsWith('Bearer ')) {
    const e = verificarToken(h.slice(7));
    if (e) return e;
  }
  const cookies = req.headers.cookie || '';
  const m = cookies.match(/(?:^|;\s*)sitri_sessao=([^;]+)/);
  return m ? verificarToken(decodeURIComponent(m[1])) : null;
}
function publico(u) {
  return {
    nome: u.nome, email: u.email, papel: u.papel, status: u.status,
    criadoEm: u.criadoEm, progresso: u.progresso || {}
  };
}
function cors(req, res) {
  const origem = req.headers.origin || '';
  if (ORIGENS.includes(origem) || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origem)) {
    res.setHeader('Access-Control-Allow-Origin', origem);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Vary', 'Origin');
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
}
function enviar(res, codigo, obj, cookie) {
  res.statusCode = codigo;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  if (cookie) res.setHeader('Set-Cookie', cookie);
  res.end(JSON.stringify(obj));
}
function cookieSessao(token) {
  return 'sitri_sessao=' + encodeURIComponent(token) +
    '; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=' + (30 * 24 * 3600);
}
async function lerCorpo(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  let bruto = '';
  for await (const pedaco of req) bruto += pedaco;
  try { return JSON.parse(bruto || '{}'); } catch (e) { return {}; }
}
const normEmail = e => String(e || '').trim().toLowerCase();

module.exports = async (req, res) => {
  cors(req, res);
  if (req.method === 'OPTIONS') { res.statusCode = 204; return res.end(); }
  try {
    if (!SECRET) return enviar(res, 500, { erro: 'Servidor sem chave de sessão configurada.' });
    if (!useBlob && !process.env.SITRI_DATA_DIR && process.env.VERCEL) {
      return enviar(res, 500, { erro: 'Armazenamento de contas ainda não conectado.' });
    }

    if (req.method === 'GET') {
      const email = emailDaSessao(req);
      if (!email) return enviar(res, 401, { erro: 'Sessão expirada. Entre de novo.' });
      const u = await lerUsuario(email);
      if (!u) return enviar(res, 404, { erro: 'Conta não encontrada.' });
      return enviar(res, 200, { usuario: publico(u) });
    }
    if (req.method !== 'POST') return enviar(res, 405, { erro: 'Método não permitido.' });

    const b = await lerCorpo(req);
    const acao = String(b.acao || '');

    if (acao === 'criar' || acao === 'entrar') {
      const email = normEmail(b.email);
      const senha = String(b.senha || '');
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return enviar(res, 400, { erro: 'Informe um e-mail válido.' });
      if (senha.length < 6) return enviar(res, 400, { erro: 'A senha precisa de pelo menos 6 caracteres.' });

      if (acao === 'criar') {
        const nome = String(b.nome || '').trim().slice(0, 80);
        if (!nome) return enviar(res, 400, { erro: 'Informe seu nome.' });
        if (await lerUsuario(email)) return enviar(res, 409, { erro: 'Já existe uma conta com esse e-mail. Faça login.' });
        const existentes = await listarUsuarios();
        const primeiro = existentes.length === 0;
        const salt = crypto.randomBytes(16).toString('hex');
        const u = {
          nome, email, salt, senhaHash: hashSenha(senha, salt),
          papel: primeiro ? 'admin' : 'leitor',
          status: primeiro ? 'autorizado' : 'pendente',
          progresso: {}, criadoEm: new Date().toISOString()
        };
        await gravarUsuario(u);
        const token = fazerToken(email);
        return enviar(res, 201, { token, usuario: publico(u) }, cookieSessao(token));
      }
      const u = await lerUsuario(email);
      if (!u || !senhaConfere(senha, u)) return enviar(res, 401, { erro: 'E-mail ou senha incorretos.' });
      const token = fazerToken(email);
      return enviar(res, 200, { token, usuario: publico(u) }, cookieSessao(token));
    }

    // Daqui em diante precisa de sessão.
    const emailSessao = emailDaSessao(req);
    if (!emailSessao) return enviar(res, 401, { erro: 'Entre na sua conta primeiro.' });
    const eu = await lerUsuario(emailSessao);
    if (!eu) return enviar(res, 404, { erro: 'Conta não encontrada.' });

    if (acao === 'sair') {
      return enviar(res, 200, { ok: true },
        'sitri_sessao=; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=0');
    }
    if (acao === 'eu') return enviar(res, 200, { usuario: publico(eu) });

    if (acao === 'paginas') {
      // Páginas do livro: só com sessão válida E conta autorizada.
      // Os arquivos de dados ficam em api/_livro/ (prefixo _ = não vira rota
      // nem arquivo estático na Vercel) e só saem por aqui, uma parte por vez.
      if (eu.status !== 'autorizado') return enviar(res, 403, { erro: 'Conta aguardando autorização.' });
      const parte = Number(b.parte);
      if (!Number.isInteger(parte) || parte < 1 || parte > 24) {
        return enviar(res, 400, { erro: 'Parte inválida.' });
      }
      try {
        const arquivo = path.join(__dirname, '_livro',
          '_paginas-' + String(parte).padStart(2, '0') + '.txt');
        const bruto = fs.readFileSync(arquivo, 'utf8');
        const paginas = bruto.match(/data:image\/[a-z]+;base64,[A-Za-z0-9+/=]+/g) || [];
        if (!paginas.length) return enviar(res, 500, { erro: 'Páginas indisponíveis.' });
        return enviar(res, 200, { parte, paginas });
      } catch (e) {
        return enviar(res, 500, { erro: 'Páginas indisponíveis.' });
      }
    }

    if (acao === 'progresso') {
      if (eu.status !== 'autorizado') return enviar(res, 403, { erro: 'Conta aguardando autorização.' });
      const p = b.progresso;
      if (!p || typeof p !== 'object') return enviar(res, 400, { erro: 'Progresso inválido.' });
      const limpo = {};
      if (Number.isFinite(p.pagina)) limpo.pagina = Math.max(1, Math.min(71, Math.round(p.pagina)));
      if (Number.isFinite(p.percentual)) limpo.percentual = Math.max(0, Math.min(100, Math.round(p.percentual)));
      if (typeof p.zoom === 'boolean') limpo.zoom = p.zoom ? 2.5 : 1;
      else if (Number.isFinite(p.zoom)) limpo.zoom = Math.max(1, Math.min(4, Math.round(p.zoom * 100) / 100));
      limpo.atualizadoEm = new Date().toISOString();
      eu.progresso = Object.assign({}, eu.progresso || {}, limpo);
      await gravarUsuario(eu);
      return enviar(res, 200, { ok: true, progresso: eu.progresso });
    }

    if (acao === 'admin-listar' || acao === 'admin-decidir') {
      if (eu.papel !== 'admin' || eu.status !== 'autorizado') {
        return enviar(res, 403, { erro: 'Só o administrador pode ver isso.' });
      }
      if (acao === 'admin-listar') {
        const todos = (await listarUsuarios())
          .sort((x, y) => String(x.criadoEm).localeCompare(String(y.criadoEm)))
          .map(u => ({
            nome: u.nome, email: u.email, papel: u.papel, status: u.status,
            criadoEm: u.criadoEm,
            pagina: (u.progresso && u.progresso.pagina) || null
          }));
        return enviar(res, 200, { usuarios: todos });
      }
      const alvoEmail = normEmail(b.email);
      const decisao = String(b.decisao || '');
      if (!['autorizar', 'recusar', 'revogar'].includes(decisao)) {
        return enviar(res, 400, { erro: 'Decisão inválida.' });
      }
      if (alvoEmail === eu.email) return enviar(res, 400, { erro: 'Você não pode mudar a própria autorização.' });
      const alvo = await lerUsuario(alvoEmail);
      if (!alvo) return enviar(res, 404, { erro: 'Cadastro não encontrado.' });
      alvo.status = decisao === 'autorizar' ? 'autorizado' : (decisao === 'recusar' ? 'recusado' : 'revogado');
      alvo.decididoEm = new Date().toISOString();
      await gravarUsuario(alvo);
      return enviar(res, 200, { ok: true, email: alvo.email, status: alvo.status });
    }

    return enviar(res, 400, { erro: 'Ação inválida.' });
  } catch (e) {
    return enviar(res, 500, { erro: 'Erro no servidor. Tente de novo.' });
  }
};
