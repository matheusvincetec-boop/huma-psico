# Huma Psico

Site institucional + sistema de prontuário (Node.js, Express, MongoDB).

## Rodar no notebook
1. Instale o Node.js 18+ e tenha o MongoDB rodando (local ou Atlas).
2. `cp .env.example .env` e edite (MONGODB_URI, JWT_SECRET).
3. `npm install` e depois `npm start`.
4. Abra http://localhost:3000 (site) e http://localhost:3000/painel.html (área restrita).

Na primeira execução, se o banco estiver vazio, são criados 4 usuários de demonstração
(helena@, marcos@, lucas@, ana@ humapsico.local) com a senha de SEED_PASSWORD.
Troque as senhas antes de qualquer uso real.

## Esqueci minha senha
Sem SMTP configurado, o link de redefinição aparece no terminal onde o servidor roda.
Com SMTP no .env, o e-mail é enviado de verdade.

## Cadastro de usuários e pacientes
- A **Administração** (admin@humapsico.local) cria usuários da equipe em *Usuários*; cada pessoa recebe um convite
  por e-mail (72 h) para definir a própria senha. Também desativa/reativa contas e reenvia convites.
- A Administração e o psicólogo técnico cadastram pacientes em *Casos > Novo paciente*. Se informar o e-mail, o
  paciente recebe convite de acesso (o prontuário só abre após autorização do responsável).
- Administração **não lê dados clínicos** (anamnese, evoluções, documentos): só gerencia pessoas, alocações e metas.
- Técnico responsável, supervisor e administração gerenciam situação, metas e estudantes alocados em cada caso.

## Publicação (GitHub Pages + Render + MongoDB Atlas)
O GitHub Pages hospeda só o site (pasta `public`); o servidor roda no Render e o banco no Atlas.
1. **Atlas**: crie um cluster gratuito, um usuário de banco e libere o acesso de rede `0.0.0.0/0`. Copie a string `mongodb+srv://...`.
2. **GitHub**: crie o repositório, envie o código (branch `main`) e em *Settings > Pages > Source* escolha **GitHub Actions**.
3. **Render**: *New > Web Service* ligado ao repositório. Build: `npm install`. Start: `npm start`.
   Variáveis: `MONGODB_URI`, `JWT_SECRET`, `NODE_ENV=production`, `BASE_URL` (URL do Render),
   `FRONTEND_URL` (https://SEU-USUARIO.github.io/NOME-DO-REPO), `CORS_ORIGIN` (https://SEU-USUARIO.github.io), `SEED_PASSWORD`.
4. Edite `public/config.js` com a URL do Render, faça commit e push: o Pages republica sozinho.
Observações: o plano gratuito do Render "dorme" após inatividade (a 1ª requisição leva ~1 min) e os arquivos enviados
(uploads) não persistem entre reinícios.
