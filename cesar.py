print(" Entrez le message à crypter :")
from turtle import mode
message = input()
print(" Entrez le décalage (clé) :")
d = int(input())
mode = input("Chiffrer (c) ou déchiffrer (d) ? ").strip().lower()
if mode == "d":
    d = -d

alphabet = list("abcdefghijklmnopqrstuvwxyz")

rendu = ""

for lettre in message.lower():
    position = -1

    for i in range(len(alphabet)):
        if alphabet[i] == lettre:
            position = i
            break

    if position >= 0:
        nouvelle_position = (position + d) % len(alphabet)
        rendu += alphabet[nouvelle_position]
    else:
        rendu += lettre

print("Message chiffré :", rendu)