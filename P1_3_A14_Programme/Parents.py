from microbit import *
import radio                                  # Squelette du programme pour le micro:bit parents
import random
import music

#Can be used to filter the communication, only the ones with the same parameters will receive messages
radio.config(group=23, channel=2, address=0x11111111)
#default : channel=7 (0-83), address = 0x75626974, group = 0 (0-255)

radio.on()
connexion_established = False
key = "KEYWORD"
connexion_key = None
nonce_list = set()
baby_state = 0
set_volume(100)
nonce_counter = 0          
milk_count = 0             
# Types : 1 connexion, 2 confirmation, 3 état d'éveil, 4 lait, 5 pleurs, 6 berceuse
list_type = ["1", "2", "3", "4", "5", "6"]         # à changer parce que dans le pdf des consignes c'est des 01, 02, 03, etc...

def hashing(string):
	"""
	Hachage d'une chaîne de caractères fournie en paramètre.
	Le résultat est une chaîne de caractères.
	Attention : cette technique de hachage n'est pas suffisante (hachage dit cryptographique) pour une utilisation en dehors du cours.

	:param (str) string: la chaîne de caractères à hacher
	:return (str): le résultat du hachage
	"""
	def to_32(value):
		"""
		Fonction interne utilisée par hashing.
		Convertit une valeur en un entier signé de 32 bits.
		Si 'value' est un entier plus grand que 2 ** 31, il sera tronqué.

		:param (int) value: valeur du caractère transformé par la valeur de hachage de cette itération
		:return (int): entier signé de 32 bits représentant 'value'
		"""
		value = value % (2 ** 32)
		if value >= 2**31:
			value = value - 2 ** 32
		value = int(value)
		return value

	if string:
		x = ord(string[0]) << 7
		m = 1000003
		for c in string:
			x = to_32((x*m) ^ ord(c))
		x ^= len(string)
		if x == -1:
			x = -2
		return str(x)
	return ""
    
def vigenere(message, key, decryption=False):
    text = ""
    key_length = len(key)
    key_as_int = [ord(k) for k in key]

    for i, char in enumerate(str(message)):
        #Letters encryption/decryption
        if char.isalpha():
            key_index = i % key_length
            if decryption:
                modified_char = chr((ord(char.upper()) - key_as_int[key_index] + 26) % 26 + ord('A'))
            else : 
                modified_char = chr((ord(char.upper()) + key_as_int[key_index] - 26) % 26 + ord('A'))
            #Put back in lower case if it was
            if char.islower():
                modified_char = modified_char.lower()
            text += modified_char
        #Digits encryption/decryption
        elif char.isdigit():
            key_index = i % key_length
            if decryption:
                modified_char = str((int(char) - key_as_int[key_index]) % 10)
            else:  
                modified_char = str((int(char) + key_as_int[key_index]) % 10)
            text += modified_char
        else:
            text += char
    return text
    
def send_packet(key, type, content):
    """
    Envoi de données fournies en paramètres
    Cette fonction permet de construire, de chiffrer puis d'envoyer un paquet via l'interface radio du micro:bit

    :param (str) key:       Clé de chiffrement
           (str) type:      Type du paquet à envoyer
           (str) content:   Données à envoyer
	:return none
    """
	global nonce_counter
	nonce_counter += 1    #donc direct le premier msg a un nonce de 1
	nonce = str(nonce_counter)   
	contenu = nonce + ":" + content
	packet = type + "|" + str(len(contenu)) + "|" + contenu      # version clair de packet
	if key:                                                     # si il y a une clé alors on chiffre sinon on envoie tel quel et du côté parent on le reçoit tel quel
		packet = vigenere(packet, key)                           # version brouillée de packet
	radio.send(packet)

#Unpack the packet, check the validity and return the type, length and content
def unpack_data(encrypted_packet, key):
    """
    Déballe et déchiffre les paquets reçus via l'interface radio du micro:bit
    Cette fonction renvoit les différents champs du message passé en paramètre

    :param (str) encrypted_packet: Paquet reçu
           (str) key:              Clé de chiffrement
	:return (srt)type:             Type de paquet
            (int)length:           Longueur de la donnée en caractères
            (str) message:         Données reçue
    """
	if key:
        paquet_clair = vigenere(encrypted_packet, key, decryption=True)
    else:
        paquet_clair = encrypted_packet
    morceaux = paquet_clair.split("|", 2)
    if len(morceaux) != 3 or not morceaux[1].isdigit() or int(morceaux[1]) != len(morceaux[2]):
        return "", "", ""
    return morceaux[0], int(morceaux[1]), morceaux[2]

def receive_packet(packet_received, key):
    """
    Traite les paquets reçus via l'interface radio du micro:bit
    Cette fonction utilise la fonction unpack_data pour renvoyer les différents champs du message passé en paramètre
    Si une erreur survient, les 3 champs sont retournés vides

    :param (str) packet_received: Paquet reçue
           (str) key:              Clé de chiffrement
	:return (srt)type:             Type de paquet
            (int)lenght:           Longueur de la donnée en caractère
            (str) message:         Données reçue
    """
	type, longueur, contenu = unpack_data(packet_received, key)
    if type == "" or type not in list_type:
        return "", "", ""
    if ":" not in contenu:
        return "", "", ""
    nonce, message = contenu.split(":", 1)
    if nonce in nonce_list:
        return "", "", ""
    nonce_list.add(nonce)     # mémorisé en dernier, une fois tout validé
    return type, len(message), message


#Calculate the challenge response
def calculate_challenge_response(challenge):
    """
    Calcule la réponse au challenge initial de connection envoyé par l'autre micro:bit

    :param (str) challenge:            Challenge reçu
	:return (srt)challenge_response:   Réponse au challenge
    """
	random.seed(int(challenge))
    challenge_response = random.randint(0, 999999)   # mêmes bornes des deux côtés
    return str(challenge_response)

#Respond to a connexion request by sending the hash value of the number received
def respond_to_connexion_request(key):
    """
    Réponse au challenge initial de connection avec l'autre micro:bit
    Si il y a une erreur, la valeur de retour est vide

    :param (str) key:                   Clé de chiffrement
	:return (srt) challenge_response:   Réponse au challenge
    """
	debut = running_time()
    while running_time() - debut < 3000:
        paquet = radio.receive()
        if paquet is not None:
            type, longueur, message = receive_packet(paquet, key)
            if type == "1" and message.isdigit():
                return answer_challenge(key, message)
    return ""

#______________________________________Fonctions ajoutées par le groupe______________________________________

def claire_lune():
    music.set_tempo(bpm=120)
    music.play(['C', 'C', 'C', 'D', 'E'])
    music.play(['D', 'C', 'E', 'D', 'D', 'C'])
    music.play(['C', 'C', 'D', 'E'])
    music.play(['D', 'C', 'E', 'D', 'C'])

def frere_jaques():
    music.set_tempo(bpm=100)
    music.play(['C', 'D', 'E', 'C', 'C', 'D', 'E', 'C', 'E', 'F', 'G'])
    music.play(['E', 'F', 'G'])

def fais_dodo():
    music.set_tempo(bpm=90)
    music.play(['C', 'E', 'G', 'G', 'A', 'G', 'E', 'C', 'D', 'E', 'F', 'E', 'D', 'C'])

def dodo():
    music.set_tempo(bpm=80)
    music.play(['G', 'G', 'A', 'B', 'B', 'A', 'G', 'E', 'G', 'G', 'A', 'B', 'A', 'G'])

def twinkle():
    music.set_tempo(bpm=100)
    music.play(['C', 'C', 'G', 'G', 'A', 'A', 'G'])
    music.play(['F', 'F', 'E', 'E', 'D', 'D', 'C'])

def barham():
    music.set_tempo(bpm=80)
    music.play(['G', 'G', 'D', 'G', 'B', 'A'])
    music.play(['G', 'G', 'D', 'G', 'A', 'G'])

def harry():
    son = ["E4:3", "E", "G", "E", "E", "G", "E", "G", "C5:", "B4:", "A", "A",
"G", "D", "E", "F", "D", "D", "E", "F", "D", "F", "B", "A", "G", "B", "C5:"]

liste_berceuse = [claire_lune(), frere_jaques(), fais_dodo(), dodo(), twinkle(), barham(), harry()]
choisie = random.choice(liste_berceuse)

while True:
    if button_a.is_pressed():
        for repetition in range (1, 5):
            choisie
#_____________________________________________________________________________________________________________________

def main():

main()
