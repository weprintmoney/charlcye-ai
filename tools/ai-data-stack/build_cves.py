#!/usr/bin/env python3
"""Build ai-data-stack/cves.json from the NVD and the CISA KEV catalog.

For each product below, query the NVD keyword search, keep the CVEs whose
description really names the product, and file each one under the stops on the
map where that software runs. Rules are deterministic, so a re-run on the same
NVD data gives the same file.

Usage: build_cves.py <cache-dir> [--offline]
Writes ai-data-stack/cves.json and <cache-dir>/review.tsv (every decision).
Leaves cves.json untouched when the CVEs and their stops have not changed.
Stops with an error, and writes nothing, if the result looks wrong: far fewer
CVEs than the current file, or a known exploited CVE missing.
Set NVD_API_KEY to use an NVD key (faster rate limit).
"""
import json, os, re, sys, time, urllib.parse, urllib.request, pathlib, datetime

ROOT = pathlib.Path(__file__).resolve().parents[2]
SINCE = "2023-01-01"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
UA = {"User-Agent": "ai-data-stack-cve-list/1.0"}
KEY = os.environ.get("NVD_API_KEY", "")
CANARIES = {"CVE-2025-3248": "Langflow", "CVE-2025-68613": "n8n"}   # both on the KEV list; must come back marked exploited

TENANT = re.compile(r"tenan(t|cy)|cross-(user|workspace|organi[sz]ation)|\bIDOR\b|insecure direct object|"
                    r"(another|other|different|any|arbitrary) (user|workspace|organi[sz]ation|account|team|project)(s|'s|s')? "
                    r"(data|files?|documents?|conversations?|chats?|messages?|memor|knowledge|collections?|flows?|"
                    r"credentials?|api keys?|secrets?|sessions?|resources?|records?|agents?|variables?|datasets?|vectors?)|"
                    r"(across|between) (users|workspaces|organi[sz]ations|accounts)|"
                    r"(belong(s|ing)? to|owned by) (another|other|a different)|namespace (isolation|filter)", re.I)
LOADS = re.compile(r"deseriali[sz]|pickle|\bload(s|ed|ing|_model|_state_dict)?\b|model file|malicious model|crafted model|"
                   r"untrusted model|checkpoint|safe_mode|weights_only|\.(pt|pth|bin|ckpt|keras|h5|onnx|gguf)\b", re.I)
NOAUTH = re.compile(r"unauthenticated|without authentication|no authentication|authentication bypass|"
                    r"missing authentication|bypass(es|ing)? authentication", re.I)
XSS = re.compile(r"cross-site scripting|\bXSS\b", re.I)
CACHE = re.compile(r"\bcach(e|ed|ing)\b", re.I)

def vdb(t, cwes):
    if TENANT.search(t) and not XSS.search(t): return ["RAG-16"]
    if NOAUTH.search(t) or "CWE-306" in cwes: return ["RAG-39"]
    return ["RAG-15"]
def ragfw(agent):
    def f(t, cwes):
        out = ["RAG-16"] if TENANT.search(t) and not XSS.search(t) else ["RAG-25"]
        return out + (["AGT-01"] if agent else [])
    return f
def chatui(t, cwes):
    if XSS.search(t): return ["RAG-32"]
    return ["RAG-16"] if TENANT.search(t) else ["RAG-25"]
def modellib(t, cwes):
    return ["GPU-23", "FT-29"] if LOADS.search(t) else []
def gateway(t, cwes):
    return ["API-02", "RAG-10"] + (["API-23"] if CACHE.search(t) else [])
def to(*ids): return lambda t, cwes: list(ids)

# (product label, NVD keyword, regex the description must match, rule)
# Names that are also ordinary words are matched case-sensitively (CASED); the rest ignore case.
CASED = {"Chroma", "Cursor", "Ray", "Codex", "Kiro", "Verba", "FederatedAI FATE", "Determined AI", "Hugging Face Transformers",
         "Flower federated", "Arize Phoenix", "Amazon Bedrock", "Vespa", "Haystack", "Aider", "Zep", "Cline", "Anyscale", "MCP server",
         "Model Context Protocol", "AutoGen"}
GENERIC = {"MCP server"}   # a category, used only when no named product claims the CVE
LEAD = 110                 # a named product must appear this early in the description to own the CVE
P = [
 # vector databases
 ("Milvus", "Milvus", r"\bMilvus\b", vdb),
 ("ChromaDB", "ChromaDB", r"\bChroma ?DB\b", vdb),
 ("ChromaDB", "Chroma", r"\bChroma\b.{0,80}(vector|embedding|AI application|database)|chroma-core", vdb),
 ("Weaviate", "Weaviate", r"\bWeaviate\b(?! Verba)", vdb),
 ("Qdrant", "Qdrant", r"\bQdrant\b", vdb),
 ("pgvector", "pgvector", r"\bpgvector\b", vdb),
 ("pgvectorscale", "pgvectorscale", r"\bpgvectorscale\b", vdb),
 ("LanceDB", "LanceDB", r"\bLanceDB\b", vdb),
 ("Faiss", "Faiss", r"\bFaiss\b", vdb),
 ("Marqo", "Marqo", r"\bMarqo\b", vdb),
 ("Vespa", "Vespa", r"\bVespa\b.{0,60}(search|engine|vespa\.ai)|vespa-engine", vdb),
 # RAG and agent frameworks, low-code builders
 ("LangChain", "LangChain", r"\b[Ll]ang[Cc]hain(?!4j)", ragfw(True)),
 ("LangChain4j", "langchain4j", r"langchain4j", ragfw(True)),
 ("LangGraph", "LangGraph", r"\bLang[Gg]raph\b", ragfw(True)),
 ("LlamaIndex", "LlamaIndex", r"\bLlama[ _-]?Index\b", ragfw(True)),
 ("Spring AI", "Spring AI", r"\bSpring AI\b", ragfw(False)),
 ("Haystack", "Haystack", r"\bHaystack\b.{0,80}(LLM|deepset|pipeline|AI|NLP)|deepset", ragfw(False)),
 ("Flowise", "Flowise", r"\bFlowise", ragfw(True)),
 ("Langflow", "Langflow", r"\bLang[Ff]low\b", ragfw(True)),
 ("Dify", "Dify", r"\bDify\b", ragfw(True)),
 ("RAGFlow", "RAGFlow", r"\bRAGFlow\b", ragfw(False)),
 ("Semantic Kernel", "Semantic Kernel", r"\bSemantic Kernel\b", ragfw(True)),
 ("n8n", "n8n", r"\bn8n\b", to("AGT-01")),
 ("AutoGPT", "AutoGPT", r"\bAuto-?GPT\b", to("AGT-01")),
 ("CrewAI", "CrewAI", r"\bCrewAI\b", to("AGT-01")),
 ("AutoGen", "AutoGen", r"\bAutoGen\b", to("AGT-01")),
 ("MetaGPT", "MetaGPT", r"\bMetaGPT\b", to("AGT-01")),
 ("OpenHands", "OpenHands", r"\bOpenHands\b", to("AGT-01")),
 ("SuperAGI", "SuperAGI", r"\bSuperAGI\b", to("AGT-01")),
 ("smolagents", "smolagents", r"\bsmolagents\b", to("AGT-01")),
 ("OpenClaw", "OpenClaw", r"\bOpenClaw\b", to("AGT-01")),
 ("Copilot Studio", "Copilot Studio", r"\bCopilot Studio\b", to("AGT-01")),
 ("browser-use", "browser-use", r"\bbrowser-use\b", to("AGT-13")),
 # chat front ends and RAG apps
 ("Open WebUI", "Open WebUI", r"\bOpen ?WebUI\b", chatui),
 ("AnythingLLM", "AnythingLLM", r"\bAnything-?LLM\b", chatui),
 ("LibreChat", "LibreChat", r"\bLibreChat\b", chatui),
 ("Lobe Chat", "Lobe Chat", r"\bLobe ?Chat\b", chatui),
 ("NextChat", "NextChat", r"\bNextChat\b|ChatGPT-Next-Web", chatui),
 ("Chainlit", "Chainlit", r"\bChainlit\b", chatui),
 ("Weaviate Verba", "Verba", r"\bVerba\b", chatui),
 ("Quivr", "Quivr", r"\bQuivr\b", chatui),
 ("PrivateGPT", "PrivateGPT", r"\bPrivateGPT\b", chatui),
 ("Khoj", "Khoj", r"\b[Kk]hoj\b", chatui),
 # document parsing
 ("Unstructured", "unstructured", r"\bunstructured(-io|\.io)?\b.{0,60}(library|ETL|partition|document)|Unstructured-IO", to("RAG-04")),
 ("Docling", "Docling", r"\bDocling\b", to("RAG-04")),
 ("MinerU", "MinerU", r"\bMinerU\b", to("RAG-04")),
 # caches, gateways, guardrails
 ("GPTCache", "GPTCache", r"\bGPTCache\b", to("RAG-19", "API-23")),
 ("LiteLLM", "LiteLLM", r"\b[Ll]ite[Ll][Ll][Mm]\b", gateway),
 ("Portkey", "Portkey", r"\bPortkey\b", gateway),
 ("One API", "one-api", r"\b(one-api|new-api)\b|songquanpeng", gateway),
 ("NeMo Guardrails", "NeMo Guardrails", r"\bNeMo Guardrails\b", to("RAG-26")),
 ("LLM Guard", "LLM Guard", r"\bLLM Guard\b", to("RAG-26")),
 ("Guardrails AI", "Guardrails AI", r"\bGuardrails AI\b|guardrails-ai", to("RAG-26")),
 # tracing and observability
 ("Langfuse", "Langfuse", r"\bLangfuse\b", to("RAG-40", "API-28")),
 ("LangSmith", "LangSmith", r"\bLang[Ss]mith\b", to("RAG-40", "API-28")),
 ("Arize Phoenix", "Arize Phoenix", r"\bPhoenix\b.{0,60}(Arize|LLM|observab|tracing)|Arize", to("RAG-40", "API-28")),
 ("Helicone", "Helicone", r"\bHelicone\b", to("RAG-40", "API-28")),
 ("Opik", "Opik", r"\bOpik\b", to("RAG-40", "API-28")),
 # inference servers and local runtimes
 ("Ollama", "Ollama", r"\bOllama\b", to("GPU-18", "EDGE-13", "API-29")),
 ("vLLM", "vLLM", r"\bvLLM\b", to("GPU-18")),
 ("Triton Inference Server", "Triton Inference Server", r"\bTriton\b", to("GPU-18")),
 ("Text Generation Inference", "text-generation-inference", r"text-generation-inference|Text Generation Inference", to("GPU-18")),
 ("llama.cpp", "llama.cpp", r"\bllama\.cpp\b", to("GPU-18", "EDGE-02")),
 ("llama-cpp-python", "llama-cpp-python", r"llama-cpp-python|llama_cpp_python", to("GPU-18", "EDGE-02")),
 ("LocalAI", "LocalAI", r"\bLocalAI\b", to("GPU-18", "EDGE-02")),
 ("TorchServe", "TorchServe", r"\bTorchServe\b", to("GPU-18")),
 ("BentoML", "BentoML", r"\bBentoML\b", to("GPU-18")),
 ("KServe", "KServe", r"\bKServe\b", to("GPU-18")),
 ("Xinference", "Xinference", r"\bXinference\b|Xorbits Inference", to("GPU-18")),
 ("SGLang", "SGLang", r"\bSGLang\b", to("GPU-18")),
 ("TensorFlow Serving", "TensorFlow Serving", r"\bTensorFlow Serving\b", to("GPU-18")),
 ("text-generation-webui", "text-generation-webui", r"text-generation-webui", to("GPU-18", "EDGE-02")),
 ("LM Studio", "LM Studio", r"\bLM Studio\b", to("EDGE-02")),
 ("GPT4All", "GPT4All", r"\bGPT4All\b", to("EDGE-02")),
 ("NVIDIA Container Toolkit", "NVIDIA Container Toolkit", r"\bNVIDIA Container Toolkit\b", to("GPU-21", "FT-12")),
 ("NVIDIA GPU Operator", "NVIDIA GPU Operator", r"\bGPU Operator\b", to("GPU-21", "FT-12")),
 # model files and the libraries that load them
 ("Hugging Face Transformers", "Hugging Face Transformers", r"\bTransformers\b", modellib),
 ("picklescan", "picklescan", r"\bpicklescan\b", to("GPU-23", "FT-29")),
 ("PyTorch", "PyTorch", r"\bPyTorch\b(?! Lightning)", modellib),
 ("Keras", "Keras", r"\bKeras\b", modellib),
 ("ONNX", "ONNX", r"\bONNX\b", modellib),
 ("safetensors", "safetensors", r"\bsafetensors\b", to("GPU-23", "FT-29")),
 ("ModelScan", "ModelScan", r"\bModelScan\b", to("GPU-23", "FT-29")),
 ("GGUF", "GGUF", r"\bGGUF\b", to("GPU-23", "EDGE-15")),
 ("Hugging Face Hub", "huggingface_hub", r"huggingface[_-]hub", to("FT-11")),
 ("Hugging Face Datasets", "Hugging Face datasets", r"\b[Dd]atasets\b.{0,40}Hugging ?Face|Hugging ?Face.{0,40}\b[Dd]atasets\b", to("FT-11")),
 # training and experiment tooling
 ("MLflow", "MLflow", r"\bMLflow\b", to("FT-15")),
 ("Weights & Biases", "wandb", r"\bwandb\b|Weights (&|and) Biases", to("FT-15")),
 ("ClearML", "ClearML", r"\bClearML\b", to("FT-15")),
 ("Aim", "aimhubio", r"aimhubio", to("FT-15")),
 ("Ray", "Anyscale", r"\bAnyscale\b|\bRay\b.{0,50}(dashboard|cluster|jobs? API|framework)", to("FT-28")),
 ("Ray", "ray-project", r"ray-project", to("FT-28")),
 ("Kubeflow", "Kubeflow", r"\bKubeflow\b", to("FT-28")),
 ("Determined AI", "Determined AI", r"\bDetermined\b", to("FT-28")),
 ("ZenML", "ZenML", r"\bZenML\b", to("FT-28")),
 ("H2O", "H2O-3", r"\bh2o(-3|\.ai)\b|H2O-3", to("FT-28")),
 ("Label Studio", "Label Studio", r"\bLabel Studio\b", to("FT-05")),
 ("Argilla", "Argilla", r"\bArgilla\b", to("FT-05")),
 ("CVAT", "CVAT", r"\bCVAT\b", to("FT-05")),
 # MCP, coding assistants, agent memory
 ("MCP server", "Model Context Protocol", r"Model Context Protocol|\bMCP\b", to("AGT-12")),
 ("MCP server", "MCP server", r"\bMCP\b", to("AGT-12")),
 ("mcp-remote", "mcp-remote", r"mcp-remote", to("AGT-12")),
 ("MCP Inspector", "MCP Inspector", r"MCP Inspector", to("AGT-12")),
 ("Cursor", "Cursor", r"\bCursor\b.{0,60}(code editor|AI|IDE|agent)|\bCursor (is|CLI|Agent)", to("AGT-26")),
 ("Claude Code", "Claude Code", r"\bClaude Code\b", to("AGT-26")),
 ("GitHub Copilot", "GitHub Copilot", r"\bGitHub Copilot\b", to("AGT-26")),
 ("Windsurf", "Windsurf", r"\bWindsurf\b", to("AGT-26")),
 ("Cline", "Cline", r"\bCline\b", to("AGT-26")),
 ("Roo Code", "Roo Code", r"\bRoo[ -]?Code\b", to("AGT-26")),
 ("Gemini CLI", "Gemini CLI", r"\bGemini CLI\b", to("AGT-26")),
 ("Codex CLI", "Codex CLI", r"\bCodex\b", to("AGT-26")),
 ("Amazon Q Developer", "Amazon Q Developer", r"\bAmazon Q\b", to("AGT-26")),
 ("Aider", "Aider", r"\b[Aa]ider\b.{0,60}(AI|pair programming|LLM)", to("AGT-26")),
 ("Continue", "Continue.dev", r"continue\.dev|continuedev", to("AGT-26")),
 ("Kiro", "Kiro", r"\bKiro\b", to("AGT-26")),
 ("Kilo Code", "Kilo Code", r"\bKilo Code\b", to("AGT-26")),
 ("OpenCode", "opencode", r"\bopencode\b(?! Systems)", to("AGT-26")),
 ("Mem0", "Mem0", r"\b[Mm]em0\b", to("AGT-18")),
 ("Zep", "Zep", r"\bZep\b.{0,60}(memory|AI|agent)|getzep", to("AGT-18")),
 ("Letta", "Letta", r"\bLetta\b|\bMemGPT\b", to("AGT-18")),
 ("Microsoft 365 Copilot", "Microsoft 365 Copilot", r"\b(Microsoft )?365 Copilot\b|M365 Copilot", to("AGT-16")),
 # hosted model platforms
 ("Azure OpenAI", "Azure OpenAI", r"\bAzure OpenAI\b", to("API-19")),
 ("Azure AI Foundry", "Azure AI Foundry", r"\bAzure AI Foundry\b|\bAzure Machine Learning\b", to("API-19")),
 ("Amazon Bedrock", "Amazon Bedrock", r"\bBedrock\b", to("API-19")),
 ("Vertex AI", "Vertex AI", r"\bVertex AI\b", to("API-19")),
 ("Amazon SageMaker", "SageMaker", r"\bSageMaker\b", to("API-19")),
 # federated learning
 ("Flower", "Flower federated", r"\bFlower\b.{0,60}federated|\bflwr\b", to("MP-14")),
 ("NVIDIA FLARE", "NVIDIA FLARE", r"\bNVFLARE\b|NVIDIA FLARE", to("MP-14")),
 ("PySyft", "PySyft", r"\bPySyft\b", to("MP-14")),
 ("FATE", "FederatedAI FATE", r"\bFATE\b", to("MP-14")),
 ("OpenFL", "OpenFL", r"\bOpenFL\b", to("MP-14")),
]

def get(url, path, tries=6):
    if path.exists(): return json.loads(path.read_text())
    if "--offline" in sys.argv: return None
    for n in range(tries):
        try:
            hdr = dict(UA, apiKey=KEY) if KEY and url.startswith(NVD) else UA
            with urllib.request.urlopen(urllib.request.Request(url, headers=hdr), timeout=90) as r:
                body = r.read().decode()
            json.loads(body); path.write_text(body); time.sleep(1 if KEY else 6.5); return json.loads(body)
        except Exception as e:
            print(f"  retry {n+1} {path.name}: {e}", file=sys.stderr); time.sleep(10 + 15 * n)
    raise SystemExit(f"gave up on {url}")

def nvd(keyword, cache):
    out, start = [], 0
    while True:
        q = urllib.parse.urlencode({"keywordSearch": keyword, "resultsPerPage": 2000, "startIndex": start}) + "&keywordExactMatch"
        slug = re.sub(r"\W+", "_", keyword.lower())
        d = get(f"{NVD}?{q}", cache / f"nvd_{slug}_{start}.json")
        if d is None: return None
        out += d["vulnerabilities"]; start += d["resultsPerPage"]
        if start >= d["totalResults"]: return out

def score(c):
    m = c.get("metrics", {})
    for k in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        xs = sorted(m.get(k, []), key=lambda x: x.get("type") != "Primary")
        if xs: return xs[0]["cvssData"]["baseScore"]
    return None

def short(t, n=150):
    t = re.sub(r"\s+", " ", t).strip()
    if len(t) <= n: return t
    cut = t[:n].rsplit(" ", 1)[0].rstrip(",;:")
    return cut + "…"

def main():
    cache = pathlib.Path(sys.argv[1]); cache.mkdir(parents=True, exist_ok=True)
    stops = {h["id"] for a in json.loads((ROOT / "ai-data-stack/data.json").read_text())["architectures"] for h in a["hops"]}
    kev = get(KEV, cache / "kev.json")
    kev_ids = {v["cveID"] for v in kev["vulnerabilities"]}
    cands, meta, review, missing = {}, {}, [], []
    for label, kw, rx, rule in P:
        rows = nvd(kw, cache)
        if rows is None: missing.append(kw); continue
        rx = re.compile(rx, 0 if kw in CASED else re.I); n = 0
        for v in rows:
            c = v["cve"]; cid = c["id"]
            desc = next((d["value"] for d in c["descriptions"] if d["lang"] == "en"), "")
            pub = c["published"][:10]; m = rx.search(desc)
            why = ("rejected" if c.get("vulnStatus") == "Rejected" else "before " + SINCE if pub < SINCE
                   else "description does not name the product" if not m
                   else "" if label in GENERIC or m.start() <= LEAD else "product is mentioned only in passing")
            if why: review.append([cid, pub, label, kw, why, desc]); continue
            meta[cid] = c; n += 1
            cands.setdefault(cid, []).append((m.start() + (10**6 if label in GENERIC else 0), label, kw, rule))
        print(f"{label:28} {kw:28} matched {len(rows):4}  candidates {n:4}", file=sys.stderr)
    if missing: raise SystemExit(f"offline and not cached: {missing}")
    found = {}
    for cid, cs in cands.items():
        cs.sort(key=lambda x: x[0]); _, label, kw, rule = cs[0]
        c = meta[cid]; desc = next(d["value"] for d in c["descriptions"] if d["lang"] == "en")
        cwes = {d["value"] for w in c.get("weaknesses", []) for d in w["description"]}
        ids = sorted(set(rule(desc, cwes))); assert set(ids) <= stops, ids
        for _, other, okw, _r in cs[1:]:
            if other != label: review.append([cid, c["published"][:10], other, okw, f"filed under {label}, named first", desc])
        if not ids: review.append([cid, c["published"][:10], label, kw, "not about loading a model file", desc]); continue
        review.append([cid, c["published"][:10], label, kw, "kept: " + " ".join(ids), desc])
        found[cid] = {"date": c["published"][:10], "product": label, "score": score(c), "kev": cid in kev_ids,
                      "text": short(desc), "stops": ids}
    by = {}
    for cid, e in found.items():
        for st in e.pop("stops"): by.setdefault(st, []).append(cid)
    for st in by: by[st].sort(key=lambda i: (found[i]["kev"], found[i]["date"], i), reverse=True)
    out = {"as_of": datetime.date.today().isoformat(), "since": SINCE, "source": "NVD keyword search; CISA KEV catalog",
           "fields": ["date", "product", "score", "exploited", "text"],
           "cves": {i: [e["date"], e["product"], e["score"], int(e["kev"]), e["text"]] for i, e in sorted(found.items())},
           "stops": dict(sorted(by.items()))}
    (cache / "review.tsv").write_text("\n".join("\t".join(r[:5] + [re.sub(r"\s+", " ", r[5])[:400]]) for r in review))
    print(f"{len(found)} CVEs on {len(by)} stops, {sum(e['kev'] for e in found.values())} in KEV", file=sys.stderr)
    target = ROOT / "ai-data-stack/cves.json"
    old = json.loads(target.read_text()) if target.exists() else {"cves": {}, "stops": {}}
    for cid, product in CANARIES.items():
        e = found.get(cid)
        if not e or e["product"] != product or not e["kev"]: raise SystemExit(f"check failed: {cid} ({product}) missing or not marked exploited")
    if len(found) < 0.9 * len(old["cves"]): raise SystemExit(f"check failed: {len(found)} CVEs, down from {len(old['cves'])}")
    if old["cves"] == json.loads(json.dumps(out["cves"])) and old["stops"] == out["stops"]:
        print("no change", file=sys.stderr); return
    added = sorted(set(out["cves"]) - set(old["cves"])); gone = sorted(set(old["cves"]) - set(out["cves"]))
    newly = sorted(i for i in out["cves"] if out["cves"][i][3] and i in old["cves"] and not old["cves"][i][3])
    lines = [f"{len(added)} added, {len(gone)} removed, {len(newly)} newly marked exploited. Total {len(found)} on {len(by)} stops.", ""]
    lines += [f"- {i} ({out['cves'][i][1]}){' exploited' if out['cves'][i][3] else ''}" for i in added[:200]]
    if len(added) > 200: lines.append(f"- and {len(added) - 200} more")
    if gone: lines += ["", "Removed: " + ", ".join(gone[:100])]
    if newly: lines += ["", "Newly marked exploited: " + ", ".join(newly)]
    (cache / "summary.md").write_text("\n".join(lines) + "\n")
    target.write_text(json.dumps(out, separators=(",", ":"), ensure_ascii=False))

if __name__ == "__main__":
    main()
