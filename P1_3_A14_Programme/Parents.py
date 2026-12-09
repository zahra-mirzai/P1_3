from microbit import *
import radio                                  # Squelette du programme pour le micro:bit parents
import random
import music
import speech

#Can be used to filter the communication, only the ones with the same parameters will receive messages
radio.config(group=14, channel=2, address=0x11111111)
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
temp_etat = ""            # dernier état de température reçu de l'enfant
temp_valeur = None         # dernière température reçue
# Types : 1 connexion, 2 confirmation, 3 état d'éveil, 4 lait, 5 pleurs, 6 berceuse, 7 température, 8 chute
list_type = ["01", "02", "03", "04", "05", "06", "07", "08"] 
NONCES_GARDES = 10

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
		if value >= 2 ** 31:
			value = value - 2 ** 32
		return int(value)

	if string:
		x = ord(string[0]) << 7
		m = 1000003
		for c in string:
			x = to_32((x * m) ^ ord(c))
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
        key_index = i % key_length
        if char.isalpha():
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
    if not nonce.isdigit() or len(nonce) > 6:     # le nonce doit être un nombre de 6 chiffres max (sinon int() pourrait planter)
        return "", "", ""
    nonce = int(nonce)    # on garde des entiers : ça prend beaucoup moins de mémoire que du texte
    if nonce in nonce_list:
        return "", "", ""
    if len(nonce_list) >= NONCES_GARDES and nonce < min(nonce_list):   # plus vieux que tous ceux qu'on garde : on ne peut plus savoir s'il a déjà été vu, on refuse
        return "", "", ""
    nonce_list.add(nonce)     # mémorisé en dernier, une fois tout validé
    if len(nonce_list) > NONCES_GARDES:           # on ne garde que les NONCES_GARDES plus récents : la mémoire ne grossit plus
        nonce_list.remove(min(nonce_list))        # on oublie le plus petit = le plus vieux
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

def answer_challenge(key, challenge):
    """
    Répond à un challenge déjà reçu : envoie le hash de la réponse (chiffré avec
    le mot de passe) et fixe la clé de session. Retourne la réponse au challenge.
    """
    global connexion_key, connexion_established
    challenge_response = calculate_challenge_response(challenge)
    send_packet(key, "02", hashing(challenge_response))
    connexion_key = key + challenge_response
    connexion_established = True
    return challenge_response

#Respond to a connexion request by sending the hash value of the number received
def respond_to_connexion_request(key):
    """
    Réponse au challenge initial de connection avec l'autre micro:bit
    Si il y a une erreur, la valeur de retour est vide

    :param (str) key:                   Clé de chiffrement
	:return (srt) challenge_response:   Réponse au challenge
    """
    nonce_list.clear()
    debut = running_time()
    while running_time() - debut < 3000:
        paquet = radio.receive()
        if paquet is not None:
            type, longueur, message = receive_packet(paquet, key)
            if type == "01" and message.isdigit():
                return answer_challenge(key, message)
    return ""

#______________________________________Fonctions ajoutées par le groupe______________________________________

#::::::::::::::::::::::::::::::::::::::Logos:::::::::::::::::::::::::::::::::::::::::::::::::::
def show_image(image, duree = 1000):
    display.show(image)      
    sleep(duree)             # il reste affiché 1 seconde (pour une autre durée : show_image(IMG_HOT, 2000))
	
IMG_BIBERON = Image('00900:'
                    '09990:'
                    '09990:'
                    '09990:'
                    '09990')

def logo_biberon():
    for i in range(5):
        display.show(IMG_BIBERON)
        sleep(65)
        display.clear()
        sleep(65)
				
IMG_HOT = Image('09090:'
                '00000:'
                '99999:'
                '09900:'
                '09900')
def logo_hot():
    for i in range(5):
        display.show(IMG_HOT)
        sleep(65)
        display.clear()
        sleep(65)


IMG_COLD = Image('90909:'
                '09990:'
                '99999:'
                '09990:'
                '90909')
def logo_cold():
    for i in range(5):
        display.show(IMG_COLD)
        sleep(65)
        display.clear()
        sleep(65)
        
IMG_MUSIC = Image('09999:'
                '09009:'
                '09009:'
                '99099:'
                '99099')
                       
def logo_music():
    for i in range(5):
        display.show(IMG_MUSIC)
        sleep(65)
        display.clear()
        sleep(65)


IMG_DANGER = Image('99999:'
                '09990:'
                '00900:'
                '00000:'
                '00900')

def danger():
    for i in range(5):
        display.show(IMG_DANGER)
        sleep(65)
        display.clear()
        sleep(65)

def stable():
    show_image(Image.YES) 

#::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::

def jouer_berceuse():
    if connexion_key:
        send_packet(connexion_key, "06", "1")
        show_image(IMG_MUSIC)
        display.show(IMG_MUSIC)
        sleep(1500)
        etat_bebe(str(baby_state))
        while pin_logo.is_touched():     # sinon la berceuse est renvoyée tant que le doigt reste posé
            sleep(50)

def etat_bebe(etat):
    if etat == "0":
        display.show(Image.ASLEEP)
    elif etat == "1":
        display.show(Image.CONFUSED)
    elif etat == "2":
        display.show(Image.ANGRY)
        
def envoyer_lait():
    if connexion_key:
        send_packet(connexion_key, "04", str(milk_count))

def memoriser_temperature(message):
    """Garde la dernière température reçue, par exemple "TROP_CHAUD:27" ou "STABLE:21"."""
    global temp_etat, temp_valeur
    if ":" in message:
        etat, valeur = message.split(":", 1)
        if valeur.lstrip("-").isdigit():
            temp_etat = etat
            temp_valeur = int(valeur)

def afficher_temperature():
    """Appui de 2 secondes sur A : logo du mode (froid, chaud, stable) puis la température."""
    if temp_valeur is None:
        display.scroll("?")
    else:
        if temp_etat == "TROP_FROID":
            show_image(IMG_COLD)
        elif temp_etat == "TROP_CHAUD":
            show_image(IMG_HOT)
        else:
            stable()
        display.scroll(str(temp_valeur) + "C")
    etat_bebe(str(baby_state))
    
# fait dire une phrase au micro:bit 
def parler(texte):
    music.stop()          
    speech.say(texte)     

def alerte_chute():
    """Le bébé est tombé : sirène et logo danger jusqu'à ce que le parent appuie sur A ou B."""
    button_a.was_pressed()      # on vide les appuis d'avant
    button_b.was_pressed()
    music.play(music.DADADADUM, wait=False, loop=True)
    while not (button_a.was_pressed() or button_b.was_pressed()):
        parler("danger, danger, danger")
        show_image(IMG_DANGER)
    music.stop()
    while button_a.is_pressed() or button_b.is_pressed():
        sleep(50)               # on attend que le doigt se lève, sinon ça compterait une dose
    etat_bebe(str(baby_state))

def radio_parent():
    global baby_state, milk_count, connexion_key, connexion_established, nonce_counter
    paquet = radio.receive()
    if paquet is None:
        return
    
    # début : demande de connexion = l'enfant vient d'être (re)branché. On la traite EN PREMIER.
    # Avant, receive_packet vérifiait d'abord le nonce : le nonce 1 de l'enfant était déjà dans nonce_list -> refusé comme "rejeu" -> le parent ne répondait plus jamais.
    type, longueur, contenu = unpack_data(paquet, key)     # unpack_data déchiffre et découpe, sans toucher aux nonces
    if type == "01" and ":" in contenu:
        challenge = contenu.split(":", 1)[1]               # .split(":", 1) = coupe au premier ":" -> nonce d'un côté, challenge de l'autre
        if challenge.isdigit() and len(challenge) <= 6:    # le challenge est un nombre de 6 chiffres maximum
            nonce_list.clear()                             # nouvelle session : on repart de zéro
            nonce_counter = 0
            reponse = answer_challenge(key, challenge)     # envoie le hash et prépare la nouvelle clé de session
            connexion_key = key + reponse
            connexion_established = True
            etat_bebe(str(baby_state))
            envoyer_lait()                                 # l'enfant repart de 0 : on lui renvoie la quantité de lait
            return
    
    if connexion_key is not None:
        type, longueur, message = receive_packet(paquet, connexion_key)
        if type != "":
            if type == "03" and message in ["0", "1", "2"]:
                baby_state = int(message)
                etat_bebe(message)
                if message == "2":
                    show_image(IMG_DANGER)
                    parler("baby very agitated")
                    etat_bebe(message)
            elif type == "04" and message.isdigit():
                milk_count = int(message)
            elif type == "05":
                if message == "1":
                    display.show(Image.SAD)
                    parler("baby is crying")
                else:
                    etat_bebe(str(baby_state))
            elif type == "07":
                memoriser_temperature(message)
                if message.startswith("TROP_CHAUD"):
                    show_image(IMG_HOT)
                    parler("too hot")
                    sleep(600)
                    etat_bebe(str(baby_state))
                elif message.startswith("TROP_FROID"):
                    show_image(IMG_COLD)
                    parler("too cold")
                    sleep(600)
                    etat_bebe(str(baby_state))
            elif type == "08":
                alerte_chute()
            return

    type, longueur, message = receive_packet(paquet, key)
    if type == "01" and message.isdigit():
        nonce_list.clear()
        nonce_counter = 0
        reponse = answer_challenge(key, message)
        connexion_key = key + reponse
        connexion_established = True
        etat_bebe(str(baby_state))
                    
def compter_biberons():
    global milk_count
    if button_a.is_pressed() and button_b.is_pressed():
        milk_count = 0
        button_a.was_pressed()      # sinon le A de ce reset compterait une dose au tour suivant
        button_b.was_pressed()
        show_image(IMG_BIBERON)
        display.show(milk_count)
        if connexion_key:
            send_packet(connexion_key, "04", str(milk_count))
        while button_a.is_pressed() or button_b.is_pressed():
            sleep(50)  #permet d'éviter que la suite se déclenche si on relâche le A ou le B un peu avant l'autre
        sleep(300)
        etat_bebe(str(baby_state)) #pour éviter que le milk_count reste affiché en permanence et qu'on ne voie plus l'agitement du bébé

    elif button_a.is_pressed():
        # appui court = une dose, appui de 2 secondes = on affiche la température
        debut = running_time()
        while button_a.is_pressed() and not button_b.is_pressed() and running_time() - debut < 2000:
            sleep(20)
        if button_b.is_pressed():
            return              # A + B : la remise à zéro se fait au prochain tour
        if button_a.is_pressed():
            afficher_temperature()
            while button_a.is_pressed():
                sleep(50)
        else:
            milk_count += 1
            show_image(IMG_BIBERON)
            display.show(milk_count)
            if connexion_key:
                send_packet(connexion_key, "04", str(milk_count))
            sleep(300)
            etat_bebe(str(baby_state))
        button_a.was_pressed()  # on vide la mémoire de l'appui

    elif button_b.was_pressed():
        if milk_count > 0:     #pour ne pas aller dans les négatifs
            milk_count -= 1
        display.show(milk_count)
        if connexion_key:
            send_packet(connexion_key, "04", str(milk_count))
        sleep(300)
        etat_bebe(str(baby_state))
        
    elif accelerometer.was_gesture("shake"):    #pour vérifier le nombre de biberons il faut secouer le micro:bit
        display.show(milk_count)
        sleep(500)
        etat_bebe(str(baby_state))


#_____________________________________________MAIN (lancement du programme complet)_______________________________________________________________________

def main():
    global connexion_established
    display.show(Image.HOUSE)
    radio.on()
    while not connexion_established:
        reponse = respond_to_connexion_request(key)
        if reponse != "":
            connexion_key = key + reponse
            connexion_established = True
        else:
            sleep(100)
    etat_bebe(str(baby_state))
    envoyer_lait()
    dernier_envoi_lait = running_time()
    while True:
        radio_parent()
        if running_time() - dernier_envoi_lait > 20000:    # signe de vie pour l'enfant
            envoyer_lait()
            dernier_envoi_lait = running_time()
        compter_biberons()
        if pin_logo.is_touched():
            jouer_berceuse()
        sleep(50)
        

main()
