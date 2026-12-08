import math

print("Entrez le message :")
message = input()

print("Entrez la clé a :")
a = int(input())

print("Entrez la clé b :")
b = int(input())

mode = input("Chiffrer (c) ou déchiffrer (d) ? ").strip().lower()

alphabet = "abcdefghijklmnopqrstuvwxyz"
n = len(alphabet)

if mode not in ("c", "d"):
    print("Erreur : choisissez c pour chiffrer ou d pour déchiffrer.")
elif math.gcd(a, n) != 1:
    print("Erreur : la clé a doit être premier avec 26.")
else:
    inverse_a = pow(a, -1, n)
    rendu = ""

    for lettre in message.lower():
        if lettre in alphabet:
            x = alphabet.index(lettre)

            if mode == "d":
                y = (inverse_a * (x - b)) % n
            else:
                y = (a * x + b) % n

            rendu += alphabet[y]
        else:
            rendu += lettre

    print("Message chiffre :", rendu)
