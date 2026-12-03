require('dotenv').config();
const path = require('path'), fs = require('fs'), crypto = require('crypto');
const express = require('express'), helmet = require('helmet'), rateLimit = require('express-rate-limit');
const mongoose = require('mongoose'), bcrypt = require('bcryptjs'), jwt = require('jsonwebtoken');
const multer = require('multer'), nodemailer = require('nodemailer');
const { Schema, model } = mongoose;

const PORT = process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET || 'dev-secret-troque-isto';
if (!process.env.JWT_SECRET) { if (process.env.NODE_ENV === 'production') { console.error('Defina JWT_SECRET no ambiente.'); process.exit(1); } console.warn('AVISO: JWT_SECRET não definido; usando valor de desenvolvimento.'); }
const BASE = process.env.BASE_URL || `http://localhost:${PORT}`;
const FRONT = (process.env.FRONTEND_URL || BASE).replace(/\/$/, ''); // onde fica o site (GitHub Pages ou o próprio servidor)
const ORIGENS = (process.env.CORS_ORIGIN || '').split(',').map(x => x.trim()).filter(Boolean);

// ---------- Modelos ----------
const User = model('User', new Schema({
  nome: String, email: { type: String, unique: true, lowercase: true, trim: true },
  senhaHash: String, tipo: { type: String, enum: ['admin', 'tecnico', 'supervisor', 'estudante', 'paciente'] },
  desc: String, telefone: String, ativo: { type: Boolean, default: true }, resetHash: String, resetExp: Date,
}, { timestamps: true }));
const ANAM = ['queixa', 'med', 'hist', 'social', 'escola', 'trab', 'hip'];
const Caso = model('Caso', new Schema({
  pacienteNome: String, nasc: Date, paciente: { type: Schema.Types.ObjectId, ref: 'User' },
  resp: { type: Schema.Types.ObjectId, ref: 'User' }, alocados: [{ type: Schema.Types.ObjectId, ref: 'User' }],
  status: { type: String, default: 'Ativo' }, sessoes: { type: Number, default: 0 }, meta: { type: Number, default: 12 },
  acesso: { type: Boolean, default: false }, solicitado: { type: Boolean, default: false },
  anam: { type: Object, default: {} }, rascunho: { type: Boolean, default: true },
}, { timestamps: true }));
const Evolucao = model('Evolucao', new Schema({ caso: Schema.Types.ObjectId, user: { type: Schema.Types.ObjectId, ref: 'User' },
  tipo: String, txt: String, tags: [String] }, { timestamps: true }));
const Agenda = model('Agenda', new Schema({ caso: Schema.Types.ObjectId, data: String, hora: String, local: String,
  mod: String, status: { type: String, default: 'Confirmado' } }, { timestamps: true }));
const Doc = model('Doc', new Schema({ caso: Schema.Types.ObjectId, nome: String, formato: String, kb: Number,
  arquivo: String, user: Schema.Types.ObjectId }, { timestamps: true }));
const Trilha = model('Trilha', new Schema({ caso: Schema.Types.ObjectId, acao: String, usuario: String, ip: String }, { timestamps: true }));
const Contato = model('Contato', new Schema({ nome: String, email: String, telefone: String, assunto: String, msg: String }, { timestamps: true }));

// ---------- Utilidades ----------
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const wrap = fn => (req, res, next) => fn(req, res, next).catch(next);
const senhaForte = s => typeof s === 'string' && s.length >= 8 && /[A-Za-z]/.test(s) && /\d/.test(s);
const log = (req, caso, acao) => Trilha.create({ caso, acao, usuario: `${req.user.nome} (${req.user.tipo})`, ip: req.ip });
const mailer = process.env.SMTP_HOST ? nodemailer.createTransport({ host: process.env.SMTP_HOST,
  port: +process.env.SMTP_PORT || 587, auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } }) : null;
async function enviarEmail(to, subject, text) {
  if (!mailer) return console.log(`\n[E-MAIL SIMULADO] Para: ${to}\n${subject}\n${text}\n`);
  await mailer.sendMail({ from: process.env.SMTP_FROM, to, subject, text });
}

// ---------- Auth ----------
const auth = wrap(async (req, res, next) => {
  const t = (req.headers.authorization || '').replace('Bearer ', '');
  try { const p = jwt.verify(t, SECRET); req.user = await User.findById(p.id); } catch { req.user = null; }
  if (!req.user || req.user.ativo === false) return res.status(401).json({ erro: 'Sessão expirada. Entre novamente.' });
  next();
});
const pub = u => ({ id: u.id, nome: u.nome, email: u.email, tipo: u.tipo, desc: u.desc, ativo: u.ativo !== false });

// Retorna o caso se o usuário pode acessá-lo. Paciente só com acesso liberado.
async function casoPermitido(req, id) {
  if (!mongoose.isValidObjectId(id)) return null;
  const c = await Caso.findById(id); if (!c) return null;
  const u = req.user;
  if (u.tipo === 'supervisor') return c;
  if (u.tipo === 'tecnico') return String(c.resp) === u.id ? c : null;
  if (u.tipo === 'estudante') return c.alocados.some(a => String(a) === u.id) ? c : null;
  if (u.tipo === 'paciente') return String(c.paciente) === u.id ? c : null;
  return null;
}
const bloqueioPaciente = (req, c) => req.user.tipo === 'paciente' && !c.acesso;
const podeEscrever = req => req.user.tipo !== 'paciente' && req.user.tipo !== 'supervisor';

const app = express();
app.set('trust proxy', 1);
app.param('id', (req, res, next, id) => mongoose.isValidObjectId(id) ? next() : res.status(404).json({ erro: 'Não encontrado.' }));
app.use(helmet({ hsts: process.env.NODE_ENV === 'production', contentSecurityPolicy: { directives: { upgradeInsecureRequests: null, defaultSrc: ["'self'"], styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
  fontSrc: ["'self'", 'https://fonts.gstatic.com'], scriptSrc: ["'self'", "'unsafe-inline'"], imgSrc: ["'self'", 'data:'] } } }));
app.use('/api', (req, res, next) => { // CORS: libera só os sites listados em CORS_ORIGIN (token vai em header, sem cookies)
  const o = req.headers.origin;
  if (o && ORIGENS.includes(o)) {
    res.setHeader('Access-Control-Allow-Origin', o); res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization'); res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,OPTIONS');
    res.setHeader('Access-Control-Expose-Headers', 'Content-Disposition');
    if (req.method === 'OPTIONS') return res.sendStatus(204);
  }
  next();
});
app.get('/health', (req, res) => res.json({ ok: true }));
app.use(express.json({ limit: '200kb' }));
app.use(express.static(path.join(__dirname, 'public')));
const lim = (n, min) => rateLimit({ windowMs: min * 60e3, max: n, standardHeaders: true, legacyHeaders: false, message: { erro: 'Muitas tentativas. Aguarde alguns minutos.' } });

app.post('/api/auth/login', lim(10, 15), wrap(async (req, res) => {
  const { email, senha } = req.body || {};
  const u = await User.findOne({ email: String(email || '').toLowerCase().trim() });
  if (!u || u.ativo === false || !(await bcrypt.compare(String(senha || ''), u.senhaHash))) return res.status(401).json({ erro: 'E-mail ou senha incorretos.' });
  res.json({ token: jwt.sign({ id: u.id }, SECRET, { expiresIn: '8h' }), user: pub(u) });
}));
app.post('/api/auth/forgot', lim(5, 15), wrap(async (req, res) => {
  const u = await User.findOne({ email: String(req.body.email || '').toLowerCase().trim() });
  if (u && u.ativo !== false) {
    const token = crypto.randomBytes(32).toString('hex');
    u.resetHash = sha(token); u.resetExp = new Date(Date.now() + 3600e3); await u.save();
    await enviarEmail(u.email, 'Huma Psico: redefinição de senha',
      `Olá, ${u.nome}.\n\nPara criar uma nova senha, acesse (válido por 1 hora):\n${FRONT}/painel.html#reset=${token}\n\nSe não foi você, ignore este e-mail.`);
  }
  res.json({ ok: true, msg: 'Se o e-mail estiver cadastrado, enviaremos as instruções.' }); // resposta igual p/ não revelar cadastros
}));
app.post('/api/auth/reset', lim(10, 15), wrap(async (req, res) => {
  const { token, senha } = req.body || {};
  if (!senhaForte(senha)) return res.status(400).json({ erro: 'A senha precisa ter 8+ caracteres, com letras e números.' });
  const u = await User.findOne({ resetHash: sha(String(token || '')), resetExp: { $gt: new Date() } });
  if (!u || u.ativo === false) return res.status(400).json({ erro: 'Link inválido ou expirado. Peça um novo.' });
  u.senhaHash = await bcrypt.hash(senha, 12); u.resetHash = undefined; u.resetExp = undefined; await u.save();
  res.json({ ok: true });
}));
app.get('/api/me', auth, (req, res) => res.json(pub(req.user)));
app.get('/api/contatos', auth, (req, res, next) => req.user.tipo === 'admin' ? next() : res.status(403).json({ erro: 'Sem permissão.' }),
  wrap(async (req, res) => res.json(await Contato.find().sort({ createdAt: -1 }).limit(200))));
app.post('/api/contato', lim(5, 15), wrap(async (req, res) => {
  const { nome, email, telefone, assunto, msg } = req.body || {};
  if (!nome || !email || !msg) return res.status(400).json({ erro: 'Preencha nome, e-mail e mensagem.' });
  await Contato.create({ nome, email, telefone, assunto, msg }); res.json({ ok: true });
}));

// ---------- Casos ----------
app.get('/api/casos', auth, wrap(async (req, res) => {
  const u = req.user, q = ['supervisor', 'admin'].includes(u.tipo) ? {} : u.tipo === 'tecnico' ? { resp: u.id }
    : u.tipo === 'estudante' ? { alocados: u.id } : { paciente: u.id };
  res.json(await Caso.find(q).sort({ updatedAt: -1 }).select('-anam'));
}));
app.get('/api/casos/:id', auth, wrap(async (req, res) => {
  const c = await casoPermitido(req, req.params.id); if (!c) return res.status(404).json({ erro: 'Caso não encontrado.' });
  if (bloqueioPaciente(req, c)) return res.json({ _id: c.id, pacienteNome: c.pacienteNome, acesso: false, solicitado: c.solicitado });
  const quem = `${req.user.nome} (${req.user.tipo})`; // evita uma linha de auditoria a cada clique na mesma sessão de consulta
  if (!(await Trilha.exists({ caso: c.id, usuario: quem, acao: 'Visualização', createdAt: { $gt: new Date(Date.now() - 10 * 60e3) } }))) await log(req, c.id, 'Visualização');
  res.json(c);
}));
app.put('/api/casos/:id/anam', auth, wrap(async (req, res) => {
  const c = await casoPermitido(req, req.params.id);
  if (!c || !podeEscrever(req)) return res.status(403).json({ erro: 'Sem permissão.' });
  const an = (req.body && req.body.anam) || {};
  ANAM.forEach(k => { if (k in an) c.anam = { ...c.anam, [k]: String(an[k]).slice(0, 5000) }; });
  c.rascunho = !!req.body.rascunho; c.markModified('anam'); await c.save();
  await log(req, c.id, 'Edição: anamnese' + (c.rascunho ? ' (rascunho)' : '')); res.json({ ok: true });
}));
app.post('/api/casos/:id/solicitar', auth, wrap(async (req, res) => {
  const c = await casoPermitido(req, req.params.id);
  if (!c || req.user.tipo !== 'paciente') return res.status(403).json({ erro: 'Sem permissão.' });
  c.solicitado = true; await c.save(); await log(req, c.id, 'Solicitação de acesso pelo paciente'); res.json({ ok: true });
}));
app.post('/api/casos/:id/autorizar', auth, wrap(async (req, res) => {
  const c = await casoPermitido(req, req.params.id);
  if (!c || req.user.tipo !== 'tecnico') return res.status(403).json({ erro: 'Apenas o psicólogo responsável autoriza.' });
  c.acesso = true; c.solicitado = false; await c.save(); await log(req, c.id, 'Edição: acesso do paciente autorizado'); res.json({ ok: true });
}));
app.get('/api/casos/:id/exportar', auth, wrap(async (req, res) => {
  const c = await casoPermitido(req, req.params.id);
  if (!c || req.user.tipo === 'paciente') return res.status(403).json({ erro: 'Sem permissão.' });
  const [evol, docs] = await Promise.all([Evolucao.find({ caso: c.id }), Doc.find({ caso: c.id }).select('nome formato kb createdAt')]);
  await log(req, c.id, 'Exportação');
  res.setHeader('Content-Disposition', `attachment; filename="prontuario-${c.id}.json"`); res.json({ caso: c, evolucoes: evol, documentos: docs });
}));
app.get('/api/casos/:id/trilha', auth, wrap(async (req, res) => {
  const c = await casoPermitido(req, req.params.id);
  if (!c || req.user.tipo === 'paciente') return res.status(403).json({ erro: 'Sem permissão.' });
  res.json(await Trilha.find({ caso: c.id }).sort({ createdAt: -1 }).limit(200));
}));

// ---------- Evoluções ----------
app.get('/api/casos/:id/evolucoes', auth, wrap(async (req, res) => {
  const c = await casoPermitido(req, req.params.id); if (!c || bloqueioPaciente(req, c)) return res.status(403).json({ erro: 'Sem acesso.' });
  res.json(await Evolucao.find({ caso: c.id }).populate('user', 'nome').sort({ createdAt: -1 }));
}));
app.post('/api/casos/:id/evolucoes', auth, wrap(async (req, res) => {
  const c = await casoPermitido(req, req.params.id); if (!c || !podeEscrever(req)) return res.status(403).json({ erro: 'Sem permissão.' });
  const { tipo, txt, tags } = req.body; if (!txt || !txt.trim()) return res.status(400).json({ erro: 'Escreva as anotações.' });
  await Evolucao.create({ caso: c.id, user: req.user.id, tipo: ['atendimento', 'supervisão', 'contato', 'retificação'].includes(tipo) ? tipo : 'atendimento',
    txt: txt.slice(0, 10000), tags: Array.isArray(tags) ? tags.slice(0, 10) : [] }); // evoluções não são editáveis: correções = retificação
  await log(req, c.id, 'Criação: evolução'); res.json({ ok: true });
}));

// ---------- Agenda ----------
app.get('/api/agenda', auth, wrap(async (req, res) => {
  const ids = (await Caso.find(req.user.tipo === 'supervisor' ? {} : req.user.tipo === 'tecnico' ? { resp: req.user.id }
    : req.user.tipo === 'estudante' ? { alocados: req.user.id } : { paciente: req.user.id }).select('pacienteNome')).map(c => c.id);
  const nomes = Object.fromEntries((await Caso.find({ _id: { $in: ids } }).select('pacienteNome')).map(c => [c.id, c.pacienteNome]));
  const ag = await Agenda.find({ caso: { $in: ids } }).sort({ data: 1, hora: 1 });
  res.json(ag.map(a => ({ ...a.toObject(), paciente: nomes[a.caso] })));
}));
app.post('/api/agenda', auth, wrap(async (req, res) => {
  if (req.user.tipo !== 'tecnico') return res.status(403).json({ erro: 'Somente psicólogos técnicos criam agendamentos.' });
  const { caso, data, hora, local, mod } = req.body; const c = await casoPermitido(req, caso);
  if (!c || !data || !hora) return res.status(400).json({ erro: 'Informe paciente, data e hora.' });
  await Agenda.create({ caso: c.id, data, hora, local, mod: mod === 'Online' ? 'Online' : 'Presencial' }); await log(req, c.id, 'Criação: agendamento'); res.json({ ok: true });
}));
app.post('/api/agenda/:id/status', auth, wrap(async (req, res) => {
  const a = await Agenda.findById(req.params.id); const c = a && await casoPermitido(req, a.caso);
  if (!c) return res.status(404).json({ erro: 'Não encontrado.' });
  if (!['Confirmado', 'Cancelado', 'Realizado'].includes(req.body.status)) return res.status(400).json({ erro: 'Status inválido.' });
  a.status = req.body.status; await a.save(); res.json({ ok: true });
}));

// ---------- Documentos ----------
const OK = { '.pdf': 'PDF', '.jpg': 'JPG', '.jpeg': 'JPG', '.png': 'PNG', '.docx': 'DOCX' };
const upload = multer({ storage: multer.diskStorage({ destination: path.join(__dirname, 'uploads'),
  filename: (r, f, cb) => cb(null, crypto.randomBytes(16).toString('hex') + path.extname(f.originalname).toLowerCase()) }),
  limits: { fileSize: 5 * 1048576 }, fileFilter: (r, f, cb) => cb(OK[path.extname(f.originalname).toLowerCase()] ? null : new Error('Formato não aceito. Envie PDF, JPG, PNG ou DOCX.'), true) });
app.get('/api/casos/:id/docs', auth, wrap(async (req, res) => {
  const c = await casoPermitido(req, req.params.id); if (!c || bloqueioPaciente(req, c)) return res.status(403).json({ erro: 'Sem acesso.' });
  res.json(await Doc.find({ caso: c.id }).sort({ createdAt: -1 }));
}));
app.post('/api/casos/:id/docs', auth, (req, res, next) => upload.single('arquivo')(req, res, e => e ? res.status(400).json({ erro: e.code === 'LIMIT_FILE_SIZE' ? 'Arquivo maior que 5 MB.' : e.message }) : next()),
  wrap(async (req, res) => {
    const c = await casoPermitido(req, req.params.id);
    if (!c || !podeEscrever(req) || !req.file) { if (req.file) fs.unlink(req.file.path, () => {}); return res.status(403).json({ erro: 'Sem permissão.' }); }
    const nome = Buffer.from(req.file.originalname, 'latin1').toString('utf8');
    await Doc.create({ caso: c.id, nome, formato: OK[path.extname(nome).toLowerCase()], kb: Math.max(1, Math.round(req.file.size / 1024)), arquivo: req.file.filename, user: req.user.id });
    await log(req, c.id, 'Criação: documento ' + nome); res.json({ ok: true });
  }));
app.get('/api/docs/:id/baixar', auth, wrap(async (req, res) => {
  const d = await Doc.findById(req.params.id); const c = d && await casoPermitido(req, d.caso);
  if (!c || bloqueioPaciente(req, c)) return res.status(404).json({ erro: 'Não encontrado.' });
  await log(req, c.id, 'Visualização: documento ' + d.nome); res.download(path.join(__dirname, 'uploads', d.arquivo), d.nome);
}));


// ---------- Usuários e cadastro de pacientes ----------
const TIPOS = ['admin', 'tecnico', 'supervisor', 'estudante', 'paciente'];
const soAdmin = (req, res, next) => req.user.tipo === 'admin' ? next() : res.status(403).json({ erro: 'Apenas a administração pode fazer isso.' });
const emailOk = e => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e || '');
async function convidar(u, novo) {
  const token = crypto.randomBytes(32).toString('hex');
  u.resetHash = sha(token); u.resetExp = new Date(Date.now() + 72 * 3600e3); await u.save();
  await enviarEmail(u.email, 'Huma Psico: ' + (novo ? 'seu acesso foi criado' : 'novo convite de acesso'),
    `Olá, ${u.nome}.\n\nSeu acesso à Huma Psico foi ${novo ? 'criado' : 'renovado'}. Para definir sua senha, acesse (válido por 72 horas):\n${FRONT}/painel.html#reset=${token}\n`);
}
async function novoUsuario({ nome, email, tipo, desc, telefone }) {
  email = String(email || '').toLowerCase().trim();
  if (!nome || String(nome).trim().length < 3) throw Object.assign(new Error('Informe o nome completo.'), { http: 400 });
  if (!emailOk(email)) throw Object.assign(new Error('E-mail inválido.'), { http: 400 });
  if (!TIPOS.includes(tipo)) throw Object.assign(new Error('Perfil inválido.'), { http: 400 });
  if (await User.exists({ email })) throw Object.assign(new Error('Já existe um usuário com este e-mail.'), { http: 400 });
  const u = await User.create({ nome: String(nome).trim().slice(0, 120), email, tipo, desc: String(desc || '').slice(0, 120), telefone: String(telefone || '').slice(0, 30),
    senhaHash: await bcrypt.hash(crypto.randomBytes(24).toString('hex'), 10) }); // senha aleatória: só entra após definir a própria via convite
  await convidar(u, true); return u;
}
const trata = fn => (req, res, next) => fn(req, res, next).catch(e => e.http ? res.status(e.http).json({ erro: e.message }) : next(e));

app.get('/api/usuarios', auth, wrap(async (req, res) => {
  if (req.user.tipo === 'admin') { const q = req.query.tipo ? { tipo: String(req.query.tipo) } : {}; return res.json((await User.find(q).sort({ nome: 1 })).map(pub)); }
  if (!['tecnico', 'supervisor'].includes(req.user.tipo)) return res.status(403).json({ erro: 'Sem permissão.' });
  const l = await User.find({ tipo: { $in: ['tecnico', 'estudante'] }, ativo: { $ne: false } }).sort({ nome: 1 });
  res.json(l.map(u => ({ id: u.id, nome: u.nome, tipo: u.tipo })));
}));
app.post('/api/usuarios', auth, soAdmin, trata(async (req, res) => {
  const u = await novoUsuario(req.body || {}); res.json({ ok: true, usuario: pub(u), emailSimulado: !mailer });
}));
app.put('/api/usuarios/:id', auth, soAdmin, trata(async (req, res) => {
  const u = mongoose.isValidObjectId(req.params.id) && await User.findById(req.params.id); if (!u) return res.status(404).json({ erro: 'Usuário não encontrado.' });
  const b = req.body || {};
  if (u.id === req.user.id && (b.ativo === false || (b.tipo && b.tipo !== 'admin'))) return res.status(400).json({ erro: 'Você não pode desativar nem rebaixar o próprio acesso.' });
  if (typeof b.nome === 'string' && b.nome.trim().length >= 3) u.nome = b.nome.trim().slice(0, 120);
  if (typeof b.desc === 'string') u.desc = b.desc.slice(0, 120);
  if (b.tipo && TIPOS.includes(b.tipo)) u.tipo = b.tipo;
  if (typeof b.ativo === 'boolean') u.ativo = b.ativo;
  await u.save(); res.json({ ok: true, usuario: pub(u) });
}));
app.post('/api/usuarios/:id/convite', auth, soAdmin, trata(async (req, res) => {
  const u = mongoose.isValidObjectId(req.params.id) && await User.findById(req.params.id); if (!u || u.ativo === false) return res.status(404).json({ erro: 'Usuário não encontrado ou inativo.' });
  await convidar(u, false); res.json({ ok: true, emailSimulado: !mailer });
}));

app.post('/api/casos', auth, trata(async (req, res) => {
  if (!['admin', 'tecnico'].includes(req.user.tipo)) return res.status(403).json({ erro: 'Sem permissão para cadastrar pacientes.' });
  const { nome, nasc, email, telefone, resp, meta } = req.body || {};
  if (!nome || String(nome).trim().length < 3) return res.status(400).json({ erro: 'Informe o nome do paciente.' });
  if (!nasc || isNaN(new Date(nasc)) || new Date(nasc) > new Date()) return res.status(400).json({ erro: 'Informe uma data de nascimento válida.' });
  let responsavel = req.user.id;
  if (req.user.tipo === 'admin') {
    const t = mongoose.isValidObjectId(resp) && await User.findOne({ _id: resp, tipo: 'tecnico', ativo: { $ne: false } });
    if (!t) return res.status(400).json({ erro: 'Escolha o psicólogo responsável.' }); responsavel = t.id;
  }
  let pac = null;
  if (email) { // com e-mail, o paciente ganha login (acesso ao prontuário só após autorização do responsável)
    const ex = await User.findOne({ email: String(email).toLowerCase().trim() });
    if (ex && ex.tipo !== 'paciente') return res.status(400).json({ erro: 'Este e-mail pertence a um usuário da equipe.' });
    pac = ex || await novoUsuario({ nome, email, tipo: 'paciente', desc: 'Paciente', telefone });
  }
  const c = await Caso.create({ pacienteNome: String(nome).trim().slice(0, 120), nasc, paciente: pac && pac.id, resp: responsavel, meta: Math.min(Math.max(+meta || 12, 1), 200) });
  await log(req, c.id, 'Criação: paciente e caso'); res.json({ ok: true, id: c.id, emailSimulado: !mailer, convidado: !!pac });
}));
app.put('/api/casos/:id/gestao', auth, trata(async (req, res) => {
  const c = mongoose.isValidObjectId(req.params.id) && await Caso.findById(req.params.id); if (!c) return res.status(404).json({ erro: 'Caso não encontrado.' });
  const u = req.user, resp = u.tipo === 'tecnico' && String(c.resp) === u.id;
  if (!['admin', 'supervisor'].includes(u.tipo) && !resp) return res.status(403).json({ erro: 'Sem permissão para gerenciar este caso.' });
  const b = req.body || {};
  if (['Ativo', 'Inativo'].includes(b.status)) c.status = b.status;
  if (b.meta != null) c.meta = Math.min(Math.max(+b.meta || 1, 1), 200);
  if (b.sessoes != null) c.sessoes = Math.min(Math.max(+b.sessoes || 0, 0), 500);
  if (Array.isArray(b.alocados)) c.alocados = (await User.find({ _id: { $in: b.alocados.filter(mongoose.isValidObjectId) }, tipo: 'estudante', ativo: { $ne: false } })).map(x => x.id);
  if (b.resp && ['admin', 'supervisor'].includes(u.tipo)) {
    const t = mongoose.isValidObjectId(b.resp) && await User.findOne({ _id: b.resp, tipo: 'tecnico', ativo: { $ne: false } });
    if (!t) return res.status(400).json({ erro: 'Psicólogo responsável inválido.' }); c.resp = t.id;
  }
  await c.save(); await log(req, c.id, 'Edição: gestão do caso (situação, alocações ou metas)'); res.json({ ok: true });
}));

app.use((e, req, res, next) => { console.error(e); res.status(500).json({ erro: 'Erro interno. Tente novamente.' }); });

// ---------- Início ----------
async function seedDemo() {
  if (await User.countDocuments()) return;
  const h = await bcrypt.hash(process.env.SEED_PASSWORD || 'Trocar@123', 12);
  const [helena, marcos, lucas, ana] = await User.create([
    { nome: 'Dra. Helena Prado', email: 'helena@humapsico.local', tipo: 'tecnico', desc: 'Psicóloga responsável', senhaHash: h },
    { nome: 'Dr. Marcos Vieira', email: 'marcos@humapsico.local', tipo: 'supervisor', desc: 'Supervisor', senhaHash: h },
    { nome: 'Lucas Almeida', email: 'lucas@humapsico.local', tipo: 'estudante', desc: 'Estagiário', senhaHash: h },
    { nome: 'Ana Souza', email: 'ana@humapsico.local', tipo: 'paciente', desc: 'Paciente', senhaHash: h }]);
  await Caso.create([{ pacienteNome: 'Ana Souza', nasc: '1998-04-12', paciente: ana.id, resp: helena.id, alocados: [lucas.id], sessoes: 8, meta: 12, solicitado: true,
    anam: { queixa: 'Ansiedade intensa em situações de avaliação acadêmica.' }, rascunho: false },
    { pacienteNome: 'Bruno Lima', nasc: '1989-09-03', resp: helena.id, alocados: [lucas.id], sessoes: 4, meta: 10 }]);
  console.log('Usuários de demonstração criados (senha: ' + (process.env.SEED_PASSWORD || 'Trocar@123') + '): helena@, marcos@, lucas@, ana@humapsico.local');
}
async function seed() {
  await seedDemo();
  if (!(await User.exists({ tipo: 'admin' }))) {
    await User.create({ nome: 'Secretaria Huma Psico', email: 'admin@humapsico.local', tipo: 'admin', desc: 'Administração', senhaHash: await bcrypt.hash(process.env.SEED_PASSWORD || 'Trocar@123', 12) });
    console.log('Administrador criado: admin@humapsico.local (senha: ' + (process.env.SEED_PASSWORD || 'Trocar@123') + '). Troque a senha.');
  }
}
mongoose.connect(process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/humapsico').then(seed).then(() =>
  app.listen(PORT, () => console.log(`Huma Psico rodando em ${BASE}`))).catch(e => { console.error('Falha ao conectar no MongoDB:', e.message); process.exit(1); });
