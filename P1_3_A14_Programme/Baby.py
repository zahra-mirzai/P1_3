from microbit import *
import radio                                              #le squelette du code pour le micro:bit baby fourni par le staff ucl
import random
import music
import speech

#Can be used to filter the communication, only the ones with the same parameters will receive messages
radio.config(group=14, channel=2, address=0x11111111)
#default : channel=7 (0-83), address = 0x75626974, group = 0 (0-255)

key = "KEYWORD"            
connexion_key = None       
nonce_list = set()         
dernier_recu = 0           
nonce_counter = 0          
milk_count = 0   

# Types : 01 connexion, 02 confirmation, 03 état d'éveil, 04 lait, 05 pleurs, 06 berceuse, 07 température, 08 chute
list_type = ["01", "02", "03", "04", "05", "06", "07", "08"]
NONCES_GARDES = 10   # pour éviter que la mémoire soit remplie
dernier_etat = 0

# Seuils de détection : À CALIBRER si nécessaire
SEUIL_MOUVEMENT = 300      
NB_MESURES = 50            
SEUIL_BRUIT = 120          
NB_BRUIT_MIN = 20          # mesures bruyantes nécessaires pour parler de pleurs
IMAGES = {"0": Image.ASLEEP, "1": Image.CONFUSED, "2": Image.ANGRY}

TEMP_MIN = 15       #En dessous de 15 °C -> trop froid
TEMP_MAX = 25       #À partir de 25 °C -> trop chaud
dernier_etat_temp = ""
dernier_envoi_temp = -30000
dernier_son_apaisement = -10000

# Détection de chute : gros boom (ou chute libre) -> silence -> pleurs
# (valeurs à calibrer sur le vrai micro:bit)
SEUIL_BOOM = 200           # niveau sonore d'un gros boom
SEUIL_SILENCE = 50         # en dessous de ça on considère que c'est le silence
NB_MESURES_SILENCE = 15    # 15 mesures x 100 ms = 1,5 s de silence d'affilée
NB_MESURES_PLEURS = 10     # 10 mesures bruyantes = 1 s de pleurs
chute_etape = 0            # 0 : rien, 1 : on attend le silence, 2 : on attend les pleurs
chute_instant = 0          # moment où on est passé à l'étape actuelle
chute_calme = 0
chute_cris = 0
chute_detectee = False

IMG_COLD = Image('90909:'
                 '09990:'
                 '99999:'
                 '09990:'
                 '90909')
IMG_HOT = Image('09090:'
                '00000:'
                '99999:'
                '09900:'
                '09900')


#----------------------Entre ces pointillés c'est du code qu'on peut ajouter/ ne fait pas partie du squelette fourni par le staff UCL-------------------------------

#_____________________________________Code1__________________________________________________________________________________________________
# Ce morceau de code là, peut être encore amélioré et y a un problème de son avec l'émission de la music, ça beugue au début, à corriger
# Sert à détecter les sons pour afficher un msg qu'on peut éventuellement remplacer par un logo
# Le seuil de chaque volume détecté, je l'ai choisi sur base de rien du tout donc à voir si ça correspond à la réalité
# Le thème des musiques est à changer car c'est des sons de jeux qui ne correspond pas à la situation au moment t


#________________________________________________Fin du code 1__________________________________________________________________________________________________
#---------------------------------------------------------------------------------------------------------------------------------------------------------------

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
        key_index = i % key_length
        #Letters encryption/decryption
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
    Envoie de données fournie en paramètres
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

#Decrypt and unpack the packet received and return the fields value
def unpack_data(encrypted_packet, key):
    """
    Déballe et déchiffre les paquets reçus via l'interface radio du micro:bit
    Cette fonction renvoit les différents champs du message passé en paramètre

    :param (str) encrypted_packet: Paquet reçu
           (str) key:              Clé de chiffrement
	:return (srt)type:             Type de paquet
            (int)lenght:           Longueur de la donnée en caractères
            (str) message:         Données reçues
    """
    if key:
        paquet_clair = vigenere(encrypted_packet, key, decryption=True)
    else:
        paquet_clair = encrypted_packet
    morceaux = paquet_clair.split("|", 2)
    if len(morceaux) != 3 or not morceaux[1].isdigit() or int(morceaux[1]) != len(morceaux[2]):
        return "", "", ""
    return morceaux[0], int(morceaux[1]), morceaux[2]


#Unpack the packet, check the validity and return the type, length and content
def receive_packet(packet_received, key):
    """
    Traite les paquets reçue via l'interface radio du micro:bit
    Cette fonction permet de construire, de chiffrer puis d'envoyer un paquet via l'interface radio du micro:bit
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
    nonce = int(nonce)     # mémorisé en dernier, une fois tout validé
    if nonce in nonce_list:
        return "", "", ""
    if len(nonce_list) >= NONCES_GARDES and nonce < min(nonce_list):    # plus vieux que tous ceux qu'on garde : on ne peut plus savoir s'il a déjà été vu, on refuse
        return "", "", ""
    nonce_list.add(nonce)
    if len(nonce_list) > NONCES_GARDES:   # on ne garde que les NONCES_GARDES plus récents : la mémoire ne grossit plus
        nonce_list.remove(min(nonce_list)) # on oublie le plus petit = le plus vieux
    return type, len(message), message


    
#Calculate the challenge response
def calculate_challenge_response(challenge):
    """
    Calcule la réponse au challenge initial de connection avec l'autre micro:bit

    :param (str) challenge:            Challenge reçu
	:return (srt)challenge_response:   Réponse au challenge
    """
    random.seed(int(challenge))
    challenge_response = random.randint(0, 999999)   # mêmes bornes des deux côtés
    return str(challenge_response)
    
#Ask for a new connection with a micro:bit of the same group
def establish_connexion(key):
    """
    Etablissement de la connexion avec l'autre micro:bit
    Si il y a une erreur, la valeur de retour est vide

    :param (str) key:                  Clé de chiffrement
	:return (srt)challenge_response:   Réponse au challenge
    """
    challenge = str(random.randint(0, 999999))
    challenge_response = calculate_challenge_response(challenge)
    send_packet(key, "01", challenge)
    debut = running_time()
    while running_time() - debut < 3000:
        paquet = radio.receive()
        if paquet is not None:
            type, longueur, message = receive_packet(paquet, key)
            if type != "" and message == hashing(challenge_response):
                return challenge_response
    return ""

  
# --------------------------------- Fonctions ajoutées par notre groupe --------------------------------------
def handle_incoming():
    """Lit la radio et mémorise la quantité de lait envoyée par le parent."""
    global milk_count, dernier_recu
    paquet = radio.receive()
    if paquet is not None and connexion_key:
        type, longueur, message = receive_packet(paquet, connexion_key)
        if type != "":
            dernier_recu = running_time()
            if type == "04" and message.isdigit():
                milk_count = int(message)
            if type == "06":
                jouer_berceuse()

def temperature_chambre(cle_session, temp_min=TEMP_MIN, temp_max=TEMP_MAX):
    global dernier_etat_temp, dernier_envoi_temp
    temp = temperature()
	
    if temp < temp_min:
        etat = "TROP_FROID"
        display.show(IMG_COLD)
    elif temp >= temp_max:
        etat = "TROP_CHAUD"
        display.show(IMG_HOT)
    else:
        etat = "STABLE"
    maintenant = running_time()
	
    # Envoie l'alerte si l'état change ou toutes les 20 secondes tant qu'il y a un problème
    if etat in ("TROP_FROID", "TROP_CHAUD"):
        if (etat != dernier_etat_temp or maintenant - dernier_envoi_temp > 20000) and cle_session:
            send_packet(cle_session, "07", etat + ":" + str(temp))
            dernier_etat_temp = etat
            dernier_envoi_temp = maintenant
    else:
        # quand tout va bien on envoie quand même la température de temps en temps,
        # et tout de suite quand on revient à la normale
        if (dernier_etat_temp != "STABLE" or maintenant - dernier_envoi_temp > 30000) and cle_session:
            send_packet(cle_session, "07", etat + ":" + str(temp))
            dernier_envoi_temp = maintenant
        dernier_etat_temp = "STABLE"

    return etat

def detecter_chute(niveau, tombe):
    """
    Cherche la suite : gros boom (ou chute libre), puis silence, puis pleurs.
    Appelée à chaque mesure (toutes les 100 ms) avec le niveau sonore.
    Met chute_detectee à True quand les trois étapes se sont suivies.
    """
    global chute_etape, chute_instant, chute_calme, chute_cris, chute_detectee
    maintenant = running_time()
    if chute_etape == 0:
        if tombe or niveau > SEUIL_BOOM:
            chute_etape = 1
            chute_instant = maintenant
            chute_calme = 0
    elif chute_etape == 1:
        if maintenant - chute_instant > 5000:      # jamais de silence : fausse alerte
            chute_etape = 0
        elif niveau < SEUIL_SILENCE:
            chute_calme += 1
            if chute_calme >= NB_MESURES_SILENCE:
                chute_etape = 2
                chute_instant = maintenant
                chute_cris = 0
        else:
            chute_calme = 0                        # le silence doit être continu
    elif chute_etape == 2:
        if maintenant - chute_instant > 15000:     # pas de pleurs : on abandonne
            chute_etape = 0
        elif niveau > SEUIL_BRUIT:
            chute_cris += 1
            if chute_cris >= NB_MESURES_PLEURS:
                chute_etape = 0
                chute_detectee = True

def analyze():
    """
    Observe l'enfant pendant 5 secondes (mouvements + bruit).
    Retourne (état, pleurs) en texte : état "0" endormi, "1" agité, "2" très agité ;
    pleurs "0" ou "1". Une chute (freefall) donne tout de suite "2".
    """
    mouvements = 0
    bruit = 0
    x0, y0, z0 = accelerometer.get_values()
    for i in range(NB_MESURES):
        sleep(100)
        handle_incoming()
        if button_b.was_pressed():
            display.show(milk_count)
        niveau = microphone.sound_level()
        tombe = accelerometer.was_gesture("freefall")
        detecter_chute(niveau, tombe)
        if chute_detectee:
            return "2", "1"
        if tombe:
            return "2", "0"
        x, y, z = accelerometer.get_values()
        delta = abs(x - x0) + abs(y - y0) + abs(z - z0)
        if delta > SEUIL_MOUVEMENT:
            mouvements += 1
        x0, y0, z0 = x, y, z
        if niveau > SEUIL_BRUIT:
            bruit += 1
    pleurs = "0"
    if bruit >= NB_BRUIT_MIN:
        pleurs = "1"
    if mouvements > 25:
        return "2", pleurs
    if mouvements > 5:
        return "1", pleurs
    return "0", pleurs

def claire_lune():
    music.set_tempo(bpm=120)
    son = ['C', 'C', 'C', 'D', 'E','D', 'C', 'E', 'D', 'D', 'C',
           'C', 'C', 'D', 'E','D', 'C', 'E', 'D', 'C']
    music.play(son, wait = False)

def frere_jaques():
    music.set_tempo(bpm=100)
    son = ['C', 'D', 'E', 'C', 'C', 'D', 'E', 'C', 'E', 'F', 'G','E', 'F', 'G']
    music.play(son, wait = False)

def fais_dodo():
    music.set_tempo(bpm=90)
    music.play(['C', 'E', 'G', 'G', 'A', 'G', 'E', 'C', 'D', 'E', 'F', 'E', 'D', 'C'], wait = False)

def dodo():
    music.set_tempo(bpm=80)
    music.play(['G', 'G', 'A', 'B', 'B', 'A', 'G', 'E', 'G', 'G', 'A', 'B', 'A', 'G'], wait = False)

def twinkle():
    music.set_tempo(bpm=100)
    music.play(['C', 'C', 'G', 'G', 'A', 'A', 'G','F', 'F', 'E', 'E', 'D', 'D', 'C'], wait = False)

def barham():
    music.set_tempo(bpm=80)
    music.play(['G', 'G', 'D', 'G', 'B', 'A', 'G', 'G', 'D', 'G', 'A', 'G'], wait = False)

def harry():
    music.set_tempo(bpm=100)
    son = ["E4:3", "E", "G", "E", "E", "G", "E", "G", "C5:", "B4:", "A", "A",
    "G", "D", "E", "F", "D", "D", "E", "F", "D", "F", "B", "A", "G", "B", "C5:"]
    music.play(son, wait = False)

def jouer_berceuse():
    liste_berceuse = [claire_lune, frere_jaques, fais_dodo, dodo, twinkle, barham, harry]
    choisie = random.choice(liste_berceuse)
    for i in range(4):
        choisie()

#---------------------------------------------------------------------------------------------------------

def main():
    global connexion_key, dernier_recu, nonce_counter, chute_detectee, dernier_son_apaisement
    radio.on()
    display.show(Image.HEART_SMALL)
	
    reponse = ""
    while reponse == "":
        nonce_list.clear()
        nonce_counter = 0
        reponse = establish_connexion(key)
    connexion_key = key + reponse
    dernier_recu = running_time()

    etat_precedent = ""
    pleurs_precedent = ""
    while True:
        etat, pleurs = analyze()
        etat_temp = temperature_chambre(connexion_key)

        if etat_temp == "STABLE":
            display.show(IMAGES[etat])
        if etat in ("1", "2") and running_time() - dernier_son_apaisement > 30000:
            jouer_berceuse
            dernier_son_apaisement = running_time()
		
        if etat != etat_precedent:
            send_packet(connexion_key, "03", etat)
            etat_precedent = etat
			
        if pleurs != pleurs_precedent:
            send_packet(connexion_key, "05", pleurs)
            pleurs_precedent = pleurs

        if chute_detectee:
            send_packet(connexion_key, "08", "1")
            chute_detectee = False
   
        if running_time() - dernier_recu > 60000: #déconnexion si aucun message du parent depuis 2 minutes
            display.show(Image.NO)
            reponse = ""
            while reponse == "":
                nonce_list.clear()
                nonce_counter = 0
                reponse = establish_connexion(key)
            connexion_key = key + reponse
            dernier_recu = running_time()
            etat_precedent = ""        # on renvoie l'état courant au parent
            pleurs_precedent = ""


main()
