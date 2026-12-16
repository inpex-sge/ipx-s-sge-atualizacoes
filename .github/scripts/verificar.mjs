// IPX-S-SGE: confere os arquivos de uma publicação antes de virar release. 16/12/2026.
// Uso: node verificar.mjs <pasta> <versao>
// Falha (código 1) se qualquer coisa não bater: assinatura com a chave de produção, conteúdo, instalador e endereços.
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync, readdirSync, statSync, openSync, readSync, closeSync, createReadStream } from "node:fs";
import path from "node:path";

const PUBLICA = "MCowBQYDK2VwAyEAggfoA6dfE9hLXlhPhdklzoMg2cQeU+XTrbyFw89/1sw=";
const CAB = "IPXU1\n", BASE = "https://github.com/inpex-sge/ipx-s-sge-atualizacoes/releases/download/";
const [pasta, versao] = process.argv.slice(2);
const erro = (m) => { console.error(`::error::${m}`); process.exit(1); };
if (!pasta || !/^\d+\.\d+\.\d+$/.test(versao ?? "")) erro("uso: verificar.mjs <pasta> <x.y.z>");

const chave = createPublicKey({ key: Buffer.from(PUBLICA, "base64"), format: "der", type: "spki" });
function canonico(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonico).join(",") + "]";
  return "{" + Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => JSON.stringify(k) + ":" + canonico(v[k])).join(",") + "}";
}
const assinado = (m) => verify(null, Buffer.from(canonico(m.dados)), chave, Buffer.from(m.assinatura, "base64"));
async function sha(arq, inicio = 0) { const h = createHash("sha256"); for await (const c of createReadStream(arq, { start: inicio })) h.update(c); return h.digest("hex"); }

const arqs = readdirSync(pasta);
const pacotes = arqs.filter((n) => n.endsWith(".ipxu"));
if (pacotes.length !== 1) erro(`esperava 1 .ipxu, achei ${pacotes.length}`);
if (!arqs.includes("atualizacao.json")) erro("falta atualizacao.json");

// pacote
const arqP = path.join(pasta, pacotes[0]);
const fd = openSync(arqP, "r"), b = Buffer.alloc(4 * 1024 * 1024); readSync(fd, b, 0, b.length, 0); closeSync(fd);
if (b.subarray(0, CAB.length).toString("latin1") !== CAB) erro("o .ipxu não tem o cabeçalho IPXU1");
const fim = b.indexOf(0x0a, CAB.length);
const m = JSON.parse(b.subarray(CAB.length, fim).toString("utf8")), d = m.dados;
if (!assinado(m)) erro("ASSINATURA DO PACOTE NÃO CONFERE com a chave de produção");
if (d.produto !== "ipx-s-sge" || d.versao !== versao) erro(`pacote é de ${d.produto} ${d.versao}, esperado ipx-s-sge ${versao}`);
if (pacotes[0] !== `IPX-S-SGE_${d.de}_${versao}.ipxu`) erro(`nome do pacote fora do padrão: ${pacotes[0]}`);
if (d.arquivo !== `${BASE}v${versao}/${pacotes[0]}`) erro(`endereço do pacote no manifesto não é o desta release: ${d.arquivo}`);
const tam = statSync(arqP).size - (fim + 1);
if (tam !== d.conteudo.tamanho || (await sha(arqP, fim + 1)) !== d.conteudo.sha256) erro("conteúdo do pacote não confere com o manifesto");
console.log(`pacote ${d.de} -> ${d.versao}: assinatura e conteúdo conferem`);

// instalador
if (d.instalador) {
  const nome = `IPX-S-SGE_Instalador_${versao}.exe`, arqI = path.join(pasta, nome);
  if (!arqs.includes(nome)) erro(`falta ${nome}`);
  if (d.instalador.arquivo !== `${BASE}v${versao}/${nome}`) erro(`endereço do instalador no manifesto não é o desta release`);
  if (statSync(arqI).size !== d.instalador.tamanho || (await sha(arqI)) !== d.instalador.sha256) erro("instalador não confere com o manifesto");
  console.log(`instalador ${nome}: confere`);
}

// lista
const l = JSON.parse(readFileSync(path.join(pasta, "atualizacao.json"), "utf8"));
if (l.formato !== "inpex-atualizacao-lista/1" || l.produto !== "ipx-s-sge" || !Array.isArray(l.pacotes) || !l.pacotes.length) erro("atualizacao.json inválido");
if (!l.pacotes.every(assinado)) erro("ASSINATURA DA LISTA NÃO CONFERE com a chave de produção");
if (l.pacotes[0].dados.versao !== versao || canonico(l.pacotes[0].dados) !== canonico(d)) erro("o primeiro pacote da lista não é o desta release");
console.log(`atualizacao.json: ${l.pacotes.length} pacote(s), assinaturas conferem`);
console.log("tudo confere");
