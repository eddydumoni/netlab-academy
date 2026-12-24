#!/usr/bin/env python3
# NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
"""Lit l'inventaire des VM d'un vCenter (API REST, vSphere 7 ou plus récent), en lecture seule.

Aucune dépendance. Les identifiants viennent de l'environnement ou de la saisie :
    export VCENTER_HOST=vcenter.lab.local VCENTER_USER=lecture@vsphere.local
    python3 inventaire.py > inventaire.json
Certificat interne : export VCENTER_CA=/chemin/ca.pem
"""
import base64
import getpass
import json
import os
import ssl
import sys
import urllib.error
import urllib.request


def appel(methode, url, ctx, entetes):
    req = urllib.request.Request(url, method=methode, headers=entetes)
    with urllib.request.urlopen(req, context=ctx, timeout=15) as rep:
        corps = rep.read()
    return json.loads(corps) if corps else None


def main():
    hote, compte = os.environ.get("VCENTER_HOST"), os.environ.get("VCENTER_USER")
    if not hote or not compte:
        print("Définissez VCENTER_HOST et VCENTER_USER.", file=sys.stderr)
        return 2
    secret = os.environ.get("VCENTER_PASSWORD") or getpass.getpass("Mot de passe : ")
    ctx = ssl.create_default_context(cafile=os.environ.get("VCENTER_CA"))
    base = f"https://{hote}/api"
    basic = base64.b64encode(f"{compte}:{secret}".encode()).decode()
    try:
        jeton = appel("POST", f"{base}/session", ctx, {"Authorization": f"Basic {basic}"})
    except urllib.error.HTTPError as err:
        print(f"Connexion refusée ({err.code}).", file=sys.stderr)
        return 1
    except urllib.error.URLError as err:
        print(f"vCenter injoignable : {err.reason}", file=sys.stderr)
        return 1
    entete = {"vmware-api-session-id": jeton}
    try:
        vms = appel("GET", f"{base}/vcenter/vm", ctx, entete)
    except urllib.error.URLError as err:
        print(f"Lecture impossible : {err}", file=sys.stderr)
        return 1
    finally:
        try:
            appel("DELETE", f"{base}/session", ctx, entete)
        except urllib.error.URLError:
            print("La session n'a pas pu être fermée.", file=sys.stderr)
    json.dump({"vms": vms}, sys.stdout, indent=2, ensure_ascii=False)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
