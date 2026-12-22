// node --experimental-strip-types server/src/version.test.ts
import { compareWithGitHub } from "./version.ts";

let failures = 0;
const ok = (cond: unknown, msg: string) => {
  console.log(`${cond ? "✔" : "✘"} ${msg}`);
  if (!cond) failures++;
};
const sha = "a".repeat(40);
const urls: string[] = [];
const answers = (...list: [number, unknown][]) =>
  (async (url: string) => {
    urls.push(url);
    const [status, body] = list.shift()!;
    return new Response(JSON.stringify(body), { status });
  }) as unknown as typeof fetch;

ok((await compareWithGitHub(sha, "master", answers([200, { ahead_by: 0 }]))).state === "current", "aucun commit manquant : à jour");
const late = await compareWithGitHub(sha, "experimental", answers([200, { ahead_by: 3 }]));
ok(late.state === "outdated" && late.missing === 3 && late.branch === "experimental", "trois commits manquants sur la branche suivie");
urls.length = 0;
const fallback = await compareWithGitHub(sha, "ma/branche", answers([404, {}], [200, { ahead_by: 1 }]));
ok(fallback.branch === "master" && urls[0]!.includes("...ma%2Fbranche?") && urls[1]!.includes("...master?"), "branche inconnue de GitHub : comparée à master");
ok((await compareWithGitHub(sha, "HEAD", answers([200, { ahead_by: 0 }]))).branch === "master", "sans branche : comparée à master");
ok((await compareWithGitHub(sha, "master", answers([404, {}]))).state === "unknown", "commit inconnu de GitHub : pas de réponse");
ok((await compareWithGitHub(sha, "master", answers([403, {}]))).state === "unknown", "limite de GitHub atteinte : jamais « à jour »");
ok((await compareWithGitHub(sha, "master", answers([200, { ahead_by: "0" }]))).state === "unknown", "réponse inattendue : jamais « à jour »");
ok((await compareWithGitHub(sha, "master", (async () => { throw new Error("hors ligne"); }) as typeof fetch)).state === "unknown", "sans internet : pas de réponse, pas d'erreur");
urls.length = 0;
ok((await compareWithGitHub("", "master", answers())).state === "unknown" && !urls.length, "version inconnue : GitHub n'est pas appelé");

console.log(failures ? `\n${failures} ÉCHEC(S)` : "\nTOUT EST OK");
process.exit(failures ? 1 : 0);
