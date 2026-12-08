#!/usr/bin/env python3
"""
Vérifications web non intrusives : en-têtes HTTP, cookies et certificat TLS.
Le script ne teste pas l'exploitation de vulnérabilités.
"""
import sys, json, ssl, socket
from datetime import datetime, timezone
from urllib.parse import urlparse
import requests
import certifi

TIMEOUT = 30

ENTETES_ATTENDUS = {
    "Strict-Transport-Security": "Force le HTTPS",
    "Content-Security-Policy": "Limite les injections XSS",
    "X-Frame-Options": "Anti-clickjacking",
    "X-Content-Type-Options": "Anti MIME-sniffing",
    "Referrer-Policy": "Fuite d'URL vers l'extérieur",
    "Permissions-Policy": "Contrôle des API navigateur",
}


def normaliser(c):
    if not c.startswith(("http://", "https://")):
        c = "https://" + c
    return c.rstrip("/")


def analyser_site(url, rap):
    with requests.get(
        url,
        timeout=TIMEOUT,
        allow_redirects=True,
        headers={"User-Agent": "TP-Scanner/1.0 (verifications non intrusives)"},
        stream=True,
    ) as r:
        rap["url_finale"] = r.url
        rap["statut_http"] = r.status_code
        rap["https"] = r.url.startswith("https://")

        bas = {k.lower(): v for k, v in r.headers.items()}
        rap["entetes_manquants"] = {
            h: ENTETES_ATTENDUS[h]
            for h in ENTETES_ATTENDUS if h.lower() not in bas
        }

        serveur = bas.get("server", "")
        rap["version_serveur_exposee"] = (
            serveur if any(ch.isdigit() for ch in serveur) else None
        )

        rap["cookies"] = []
        for morceau in r.raw.headers.getlist("Set-Cookie"):
            nom = morceau.partition("=")[0].strip()
            attributs = [
                attribut.strip().lower() for attribut in morceau.split(";")[1:]
            ]
            rap["cookies"].append({
                "nom": nom.strip(),
                "secure": "secure" in attributs,
                "httponly": "httponly" in attributs,
                "samesite": any(
                    attribut.startswith("samesite=") for attribut in attributs
                ),
            })

        rap["alertes"] = []
        if not rap["https"]:
            rap["alertes"].append(
                "La page finale n'utilise pas HTTPS."
            )
        for entete in rap["entetes_manquants"]:
            rap["alertes"].append(
                f"En-tête de sécurité absent : {entete}."
            )
        for cookie in rap["cookies"]:
            if rap["https"] and not cookie["secure"]:
                rap["alertes"].append(
                    f"Le cookie {cookie['nom']} n'a pas l'attribut Secure."
                )
            if not cookie["httponly"]:
                rap["alertes"].append(
                    f"Le cookie {cookie['nom']} n'a pas l'attribut HttpOnly."
                )
            if not cookie["samesite"]:
                rap["alertes"].append(
                    f"Le cookie {cookie['nom']} n'a pas l'attribut SameSite."
                )


def verifier_tls(hote, port, rap):
    ctx = ssl.create_default_context(cafile=certifi.where())
    try:
        with socket.create_connection((hote, port), timeout=TIMEOUT) as s:
            with ctx.wrap_socket(s, server_hostname=hote) as ss:
                expire_le = ss.getpeercert().get("notAfter")
                date_expiration = datetime.fromtimestamp(
                    ssl.cert_time_to_seconds(expire_le), timezone.utc
                )
                rap["tls"] = {
                    "protocole": ss.version(),
                    "expire_le": date_expiration.isoformat(timespec="seconds"),
                }
                jours = (date_expiration - datetime.now(timezone.utc)).days
                if jours < 30:
                    rap["alertes"].append(
                        f"Le certificat TLS expire dans {jours} jour(s)."
                    )
    except (OSError, ssl.SSLError, ValueError) as e:
        rap["tls"] = {"erreur": str(e)}
        rap["alertes"].append(
            "La vérification du certificat TLS a échoué."
        )


def demander_site():
    try:
        site = input("Entrez le nom ou l'URL du site à analyser : ").strip()
    except EOFError:
        sys.exit("Erreur : aucun site saisi.")
    if not site:
        sys.exit("Erreur : vous devez saisir un nom de site.")

    url = normaliser(site)
    try:
        parsed = urlparse(url)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        sys.exit("Erreur : l'URL ou le port fourni est invalide.")
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        sys.exit("Erreur : saisissez un nom de domaine ou une URL HTTP(S) valide.")
    return url, parsed


def main():
    url, parsed = demander_site()
    try:
        confirmation = input(
            "Confirmez-vous que vous êtes autorisé à analyser ce site ? "
            "(oui/non) : "
        ).strip().lower()
    except EOFError:
        sys.exit("Analyse annulée : confirmation absente.")
    if confirmation not in ("oui", "o", "yes", "y"):
        sys.exit("Analyse annulée.")

    hote = parsed.hostname
    rap = {"cible": url,
           "date": datetime.now(timezone.utc).isoformat(timespec="seconds")}

    try:
        analyser_site(url, rap)
        if rap["https"]:
            cible_finale = urlparse(rap["url_finale"])
            verifier_tls(
                cible_finale.hostname,
                cible_finale.port or 443,
                rap,
            )
    except requests.RequestException as e:
        print("Erreur réseau :", e)
        sys.exit(1)

    fichier = hote.replace(".", "_") + "_rapport.json"
    with open(fichier, "w", encoding="utf-8") as f:
        json.dump(rap, f, indent=2, ensure_ascii=False)

    print(json.dumps(rap, indent=2, ensure_ascii=False))
    print(f"\nRapport enregistré : {fichier}")


if __name__ == "__main__":
    main()