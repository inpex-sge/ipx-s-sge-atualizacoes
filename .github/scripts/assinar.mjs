#!/usr/bin/env node
// IPX-S-SGE: assina com a chave de produção um pacote de atualização (.ipxu) já montado. 16/12/2026 (Matheus).
// 2.20.3 (17/12/2026): entrou na fonte (tools/atualizacao), com o Assinar_Atualizacao_IPX-S-SGE.bat que recebe a versão.
// Teste: tests/escolar/teste_assinar_atualizacao.py (chave de bancada no papel da de produção, chave errada, conteúdo
// corrompido e senha errada). Este arquivo não tem chave privada: só a pública de produção, para conferir.
//
//   node assinar.mjs <pacote.ipxu> --chave <atualizacao_privada.pem> --saida <pasta>
//
// O pacote é montado fora deste PC (publicar.mjs pacote) e chega aqui com uma assinatura de bancada, que não vale nas
// escolas. Este programa:
//   1. confere que o conteúdo do pacote é o mesmo descrito no manifesto (SHA-256) e, se o instalador estiver ao lado, ele também;
//   2. mostra o que vai ser assinado;
//   3. pede a senha da chave (não aparece na tela) e confere que a chave é a de produção do IPX-S-SGE;
//   4. grava em <saida> o pacote assinado, o atualizacao.json e confere as duas assinaturas.
// O manifesto não muda: só a assinatura é trocada. O arquivo de entrada não é alterado.
import { createHash, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { createReadStream, createWriteStream, existsSync, readFileSync, writeFileSync, mkdirSync, statSync, openSync, readSync, closeSync } from "node:fs";
import path from "node:path";
import { once } from "node:events";

const CABECALHO = "IPXU1\n", FORMATO = "inpex-atualizacao/2", FORMATO_LISTA = "inpex-atualizacao-lista/1", PRODUTO = "ipx-s-sge";
// chave pública de produção (a mesma de services/core-api/src/atualizacao/chave_publica.ts)
const PUBLICA_PRODUCAO = "MCowBQYDK2VwAyEAggfoA6dfE9hLXlhPhdklzoMg2cQeU+XTrbyFw89/1sw=";

const args = process.argv.slice(2);
const op = (n) => { const i = args.indexOf(`--${n}`); return i >= 0 ? args[i + 1] : undefined; };
const sair = (m) => { console.error(`\nERRO: ${m}`); process.exit(1); };

/** Mesma serialização do servidor e do publicar.mjs: chaves em ordem, sem espaços. */
function canonico(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonico).join(",") + "]";
  return "{" + Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => JSON.stringify(k) + ":" + canonico(v[k])).join(",") + "}";
}
function perguntarSenha(texto) {
  if (process.env.IPX_ATUALIZACAO_SENHA) return Promise.resolve(process.env.IPX_ATUALIZACAO_SENHA);
  if (!process.stdin.isTTY) sair("sem terminal para digitar a senha");
  return new Promise((res) => {
    process.stdout.write(texto); let s = "";
    process.stdin.setRawMode(true); process.stdin.resume(); process.stdin.setEncoding("utf8");
    const ao = (c) => {
      for (const ch of c) {
        if (ch === "\r" || ch === "\n") { process.stdin.setRawMode(false); process.stdin.pause(); process.stdin.off("data", ao); process.stdout.write("\n"); return res(s); }
        if (ch === "\u0003") { process.stdout.write("\n"); process.exit(130); }
        if (ch === "\u007f" || ch === "\b") s = s.slice(0, -1); else s += ch;
      }
    };
    process.stdin.on("data", ao);
  });
}
async function sha256(arq, inicio = 0) {
  const h = createHash("sha256"); for await (const c of createReadStream(arq, { start: inicio })) h.update(c); return h.digest("hex");
}
const mb = (n) => `${(n / 1024 ** 2).toFixed(1)} MB`;

const entrada = args[0], chv = op("chave"), saida = op("saida");
if (!entrada || entrada.startsWith("--") || !chv || !saida) sair("uso: node assinar.mjs <pacote.ipxu> --chave <atualizacao_privada.pem> --saida <pasta>");
if (!existsSync(entrada)) sair(`não achei ${entrada}`);
if (!existsSync(chv)) sair(`não achei a chave ${chv}`);

// manifesto: primeira linha depois do cabeçalho
const fd = openSync(entrada, "r"), b = Buffer.alloc(4 * 1024 * 1024); const lidos = readSync(fd, b, 0, b.length, 0); closeSync(fd);
if (b.subarray(0, CABECALHO.length).toString("latin1") !== CABECALHO) sair("o arquivo não é um pacote .ipxu");
const fim = b.indexOf(0x0a, CABECALHO.length);
if (fim < 0 || fim >= lidos) sair("manifesto do pacote ilegível");
const m = JSON.parse(b.subarray(CABECALHO.length, fim).toString("utf8"));
const d = m.dados ?? {};
if (d.formato !== FORMATO || d.produto !== PRODUTO) sair(`o pacote não é do IPX-S-SGE (${d.produto ?? "?"})`);
const inicioConteudo = fim + 1;

console.log("\n Conferindo o conteúdo do pacote…");
const tam = statSync(entrada).size - inicioConteudo;
if (tam !== d.conteudo?.tamanho) sair(`tamanho do conteúdo diferente do manifesto (${tam} x ${d.conteudo?.tamanho}): o arquivo chegou incompleto`);
if ((await sha256(entrada, inicioConteudo)) !== d.conteudo.sha256) sair("o conteúdo do pacote não confere com o manifesto: o arquivo chegou corrompido");
console.log("  conteúdo confere.");
const pastaEntrada = path.dirname(path.resolve(entrada));
if (d.instalador) {
  const inst = path.join(pastaEntrada, path.basename(d.instalador.arquivo));
  if (existsSync(inst)) {
    console.log(`  conferindo ${path.basename(inst)}…`);
    if (statSync(inst).size !== d.instalador.tamanho || (await sha256(inst)) !== d.instalador.sha256) sair(`${path.basename(inst)} não confere com o manifesto`);
    console.log("  instalador confere.");
  } else console.log(`  (o ${path.basename(d.instalador.arquivo)} não está nesta pasta; ele é conferido pelo SHA-256 do manifesto quando a escola baixar)`);
}

const r = d.resumo ?? {};
console.log(`\n Vai ser assinado:
  Atualização: ${d.de} -> ${d.versao}   (publicada ${d.publicada})
  Pacote:      ${path.basename(entrada)} (${mb(statSync(entrada).size)}), ${r.alterados ?? "?"} alterado(s), ${r.novos ?? "?"} novo(s), ${r.removidos ?? "?"} removido(s)
  Endereço:    ${d.arquivo}
  Instalador:  ${d.instalador ? `${d.instalador.arquivo} (${mb(d.instalador.tamanho)})` : "não vai junto"}
  ${d.livre ? "LIVRE: vale mesmo com licença de atualizações vencida" : "Respeita a data de atualizações da licença"}
  Novidades:`);
for (const n of d.novidades ?? []) console.log(`   - ${n}`);
console.log("");

const senha = await perguntarSenha(" Senha da chave de atualização: ");
let k; try { k = createPrivateKey({ key: readFileSync(chv), passphrase: senha }); } catch { sair("senha errada ou arquivo de chave inválido"); }
const pub = createPublicKey(k);
const der = pub.export({ type: "spki", format: "der" }).toString("base64");
if (der !== PUBLICA_PRODUCAO) sair("esta chave NÃO é a chave de produção do IPX-S-SGE. Nada foi assinado.");

const novo = { dados: d, assinatura: sign(null, Buffer.from(canonico(d)), k).toString("base64") };
mkdirSync(saida, { recursive: true });
const destino = path.join(saida, path.basename(entrada));
if (path.resolve(destino) === path.resolve(entrada)) sair("a pasta de saída precisa ser outra (o arquivo de entrada não é alterado)");
const s = createWriteStream(destino);
s.write(CABECALHO + JSON.stringify(novo) + "\n");
for await (const c of createReadStream(entrada, { start: inicioConteudo })) if (!s.write(c)) await once(s, "drain");
s.end(); await once(s, "finish");

// lista: a que já estiver na saída + este pacote (o mesmo de -> para é trocado), 30 mais novos
const comparar = (a, x) => { const p = (v) => v.split(".").map(Number), u = p(a), w = p(x); for (let i = 0; i < 3; i++) if (u[i] !== w[i]) return u[i] - w[i]; return 0; };
const arqLista = path.join(saida, "atualizacao.json");
let lista = { formato: FORMATO_LISTA, produto: PRODUTO, pacotes: [] };
if (existsSync(arqLista)) { try { const l = JSON.parse(readFileSync(arqLista, "utf8")); if (l.formato === FORMATO_LISTA && Array.isArray(l.pacotes)) lista = l; } catch { /* nova */ } }
lista.pacotes = [novo, ...lista.pacotes.filter((p) => !(p.dados?.de === d.de && p.dados?.versao === d.versao))]
  .sort((a, x) => comparar(x.dados.versao, a.dados.versao)).slice(0, 30);
writeFileSync(arqLista, JSON.stringify(lista, null, 1));

// conferência final com a chave pública de produção
const chavePub = createPublicKey({ key: Buffer.from(PUBLICA_PRODUCAO, "base64"), format: "der", type: "spki" });
const ok = (x) => verify(null, Buffer.from(canonico(x.dados)), chavePub, Buffer.from(x.assinatura, "base64"));
const bb = Buffer.alloc(4 * 1024 * 1024); const f2 = openSync(destino, "r"); readSync(f2, bb, 0, bb.length, 0); closeSync(f2);
const m2 = JSON.parse(bb.subarray(CABECALHO.length, bb.indexOf(0x0a, CABECALHO.length)).toString("utf8"));
const l2 = JSON.parse(readFileSync(arqLista, "utf8"));
if (!ok(m2) || !l2.pacotes.every(ok)) sair("a assinatura gravada não confere. Não publique estes arquivos.");
console.log(`\n Pronto. Assinatura confere no pacote e na lista:\n  ${destino}\n  ${arqLista}\n Avise o Claude.`);
