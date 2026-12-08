print("Entrez le message :")
message = input()

print("Entrez la clé (lettres uniquement) :")
cle = input().strip().lower()

mode = input("Chiffrer (c) ou déchiffrer (d) ? ").strip().lower()

alphabet = "abcdefghijklmnopqrstuvwxyz"

if mode not in ("c", "d"):
    print("Erreur : choisissez c pour chiffrer ou d pour déchiffrer.")
elif not cle or any(lettre not in alphabet for lettre in cle):
    print("Erreur : la clé doit contenir uniquement des lettres.")
else:
    rendu = ""
    indice_cle = 0

    for lettre in message.lower():
        if lettre in alphabet:
            position = alphabet.index(lettre)
            decalage = alphabet.index(cle[indice_cle % len(cle)])

            if mode == "d":
                decalage = -decalage

            nouvelle_position = (position + decalage) % len(alphabet)
            rendu += alphabet[nouvelle_position]
            indice_cle += 1
        else:
            rendu += lettre

    print("Message chiffre :", rendu)
