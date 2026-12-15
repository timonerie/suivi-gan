#!/usr/bin/env python3
"""Envoie les alertes en arrière-plan (Web Push) aux abonnés de l'appli après un nouveau GAN.
Aucune dépendance en dehors de « cryptography » (déjà installée avec pdfplumber)."""
import base64, hashlib, json, os, re, sys, time, urllib.request, urllib.error
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HOTES = re.compile(r"^https://([a-z0-9-]+\.)*(googleapis\.com|mozilla\.com|windows\.com|apple\.com)/", re.I)
RE_CARTE = re.compile(r"^\d{4,5}[A-Z]?$")
b64e = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
b64d = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def chiffrer(ua_pub_b64, auth_b64, data, eph=None, salt=None):
    """Chiffrement Web Push (RFC 8291, aes128gcm)."""
    ua_pub, auth = b64d(ua_pub_b64), b64d(auth_b64)
    eph = eph or ec.generate_private_key(ec.SECP256R1())
    as_pub = eph.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    secret = eph.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_pub))
    salt = salt or os.urandom(16)
    ikm = HKDF(hashes.SHA256(), 32, auth, b"WebPush: info\0" + ua_pub + as_pub).derive(secret)
    cek = HKDF(hashes.SHA256(), 16, salt, b"Content-Encoding: aes128gcm\0").derive(ikm)
    nonce = HKDF(hashes.SHA256(), 12, salt, b"Content-Encoding: nonce\0").derive(ikm)
    return salt + (4096).to_bytes(4, "big") + bytes([len(as_pub)]) + as_pub + AESGCM(cek).encrypt(nonce, data + b"\x02", None)


def vapid(endpoint, priv, sujet):
    """En-tête d'autorisation VAPID (RFC 8292)."""
    pub = b64e(priv.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))
    aud = re.match(r"^(https://[^/]+)", endpoint).group(1)
    j = lambda o: b64e(json.dumps(o, separators=(",", ":")).encode())
    corps = j({"typ": "JWT", "alg": "ES256"}) + "." + j({"aud": aud, "exp": int(time.time()) + 43200, "sub": sujet})
    r, s = decode_dss_signature(priv.sign(corps.encode(), ec.ECDSA(hashes.SHA256())))
    return f"vapid t={corps}.{b64e(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}, k={pub}"


def appel(url, donnees=None, entetes=None, methode="GET"):
    req = urllib.request.Request(url, data=donnees, headers={"User-Agent": "Mozilla/5.0 (compatible; suivi-gan-push/1.0)", **(entetes or {})}, method=methode)
    with urllib.request.urlopen(req, timeout=25) as r:
        return r.status, r.read()


def envoyer(abonne, message, priv, sujet):
    s = abonne["sub"]
    if not HOTES.match(s["endpoint"]): raise ValueError("hôte non autorisé")
    corps = chiffrer(s["keys"]["p256dh"], s["keys"]["auth"], json.dumps(message, ensure_ascii=False).encode())
    en = {"Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream", "TTL": "86400",
          "Urgency": "normal", "Topic": "gan" + str(message.get("tag", ""))[-20:].replace("-", ""),
          "Authorization": vapid(s["endpoint"], priv, sujet)}
    return appel(s["endpoint"], corps, en, "POST")[0]


def main():
    api, jeton, cle = (os.environ.get(k, "").strip() for k in ("PUSH_API", "ADMIN_TOKEN", "VAPID_PRIVATE"))
    if not (api and jeton and cle): print("Alertes en arrière-plan non configurées."); return
    api = api.rstrip("/")
    test = os.environ.get("PUSH_TEST", "").strip().lower() == "true"
    data = json.load(open("corrections.json")); gan = int(data["gan"])
    dernier = json.load(open("push_etat.json")).get("gan", 0) if os.path.exists("push_etat.json") else 0
    if gan <= dernier and not test: print("Rien à envoyer."); return
    touchees = {c for c, l in data["corrections"].items() if any(e["gan"] == gan for e in l)}
    try: priv = ec.derive_private_key(int.from_bytes(b64d(cle), "big"), ec.SECP256R1())
    except Exception: sys.exit("ÉCHEC : le secret VAPID_PRIVATE est illisible (recopie-le sans espace ni retour à la ligne).")
    sujet = "https://github.com/" + os.environ.get("GITHUB_REPOSITORY", "suivi-gan")
    try:
        _, brut = appel(api + "/abonnes", entetes={"Authorization": "Bearer " + jeton}); abonnes = json.loads(brut)
    except urllib.error.HTTPError as e:
        sys.exit(f"ÉCHEC : le service Cloudflare répond HTTP {e.code} " + {401: "(ADMIN_TOKEN différent entre GitHub et Cloudflare)", 403: "(accès refusé par Cloudflare avant d'atteindre le service)", 404: "(adresse PUSH_API incorrecte)", 500: "(stockage ABONNES non relié ou mal nommé)"}.get(e.code, ""))
    except urllib.error.URLError as e:
        sys.exit(f"ÉCHEC : service injoignable ({e.reason}) : vérifie la variable PUSH_API.")
    except ValueError:
        sys.exit("ÉCHEC : réponse inattendue du service : vérifie la variable PUSH_API.")
    ok = ko = 0; purge = []; echecs = {}
    def noter(a, code):
        h = re.match(r"https://([^/]+)", a["sub"]["endpoint"]).group(1); echecs[f"{code} ({h})"] = echecs.get(f"{code} ({h})", 0) + 1
    for a in abonnes:
        if test:
            msg = {"title": "Suivi des corrections GAN — test", "body": "Les alertes en arrière-plan fonctionnent ✓", "url": "./", "tag": "test"}
            try: envoyer(a, msg, priv, sujet); ok += 1
            except urllib.error.HTTPError as e:
                ko += 1; noter(a, e.code)
                if e.code in (404, 410): purge.append(a["id"])
            except Exception as e: ko += 1; noter(a, type(e).__name__)
            continue
        cartes = sorted({c for c in a.get("cartes", []) if RE_CARTE.match(str(c))} & touchees)
        if not cartes: continue
        liste = ", ".join(cartes[:12]) + (f" (+{len(cartes) - 12})" if len(cartes) > 12 else "")
        msg = {"title": f"Suivi des corrections GAN — GAN {gan % 100:02d}/{gan // 100:02d}", "body": "À corriger : " + liste,
               "url": "./#" + cartes[0] if len(cartes) == 1 else "./", "tag": f"gan-{gan}"}
        try: envoyer(a, msg, priv, sujet); ok += 1
        except urllib.error.HTTPError as e:
            ko += 1; noter(a, e.code)
            if e.code in (404, 410): purge.append(a["id"])
        except Exception as e: ko += 1; noter(a, type(e).__name__)
    if purge: appel(api + "/purger", json.dumps({"ids": purge}).encode(), {"Authorization": "Bearer " + jeton, "Content-Type": "application/json"}, "POST")
    detail = (" · échecs : " + ", ".join(f"{k} ×{v}" for k, v in echecs.items())) if echecs else ""
    if not abonnes: print("AUCUN ABONNÉ enregistré dans le service : ouvre l’appli, « Mes cartes », et vérifie la ligne « Abonnement au service d’alertes ».")
    if test: print(f"TEST : {ok} alerte(s) de test envoyée(s) sur {len(abonnes)} abonné(s), {ko} échec(s), {len(purge)} expiré(s) retiré(s)." + detail); return
    json.dump({"gan": gan}, open("push_etat.json", "w"))
    print(f"GAN {gan} : {ok} alerte(s) envoyée(s), {ko} échec(s), {len(purge)} abonnement(s) expiré(s) retiré(s)." + detail)


if __name__ == "__main__":
    main()
