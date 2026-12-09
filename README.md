- 1. Matériel et logiciels

- 2 micro:bit de type V2
- 2 câbles USB (et si besoin 2 blocs de piles pour les faire fonctionner sans ordinateur)
- Les micro:bits communiquent par radio de manière chiffrée (group=14, channel=2, address=0x11111111)

- 2. Démarrage et connexion

1. Allumez le micro:bit Parent : l'icône maison (Image.HOUSE) s'affiche et il attend une demande de connexion.
2. Allumez le micro:bit Enfant : il affiche un petit cœur (Image.HEART_SMALL) et lance la connexion avec le parent.
3. Une fois la clé de session établie, le micro:bit parent affiche l'état d'éveil du bébé avec un emoji : (ASLEEP, CONFUSED ou ANGRY).

- 3. Utilisation côté Parent

* Ajouter une dose de lait (+1) : appuyer brièvement sur le bouton A (clignotement emoji biberon puis affichage du compte de biberon).
* Retirer une dose de lait (-1) : appuyer sur le bouton B (minimum 0).
* Remettre le compteur de lait à 0 : appuyer simultanément sur A et B.
* Consulter le total de lait : secouer le micro:bit.
* Consulter la température reçue : maintenir le bouton A appuyé pendant environ 2 secondes (icône froid, chaud ou stable puis défilement en °C).
* Envoyer une berceuse à distance : toucher le logo tactile (pin_logo).
* Quitter une alerte lors d'une chute : appuyer sur A ou B pour arrêter l'alerte sonore et visuelle.

- 4. Fonctionnement côté Enfant

* Surveillance continue : analyse les mouvements (accéléromètre) et le bruit/pleurs (microphone) par cycles de 5 secondes, ainsi que la température de la chambre.
* Alertes envoyées au parent :
  * Changement d'état d'éveil (0 endormi, 1 agité, 2 très agité) et déclenchement automatique d'une berceuse si l'état est supérieur à 0.
  * Détection de pleurs (Envoie pleurs = 1 au parent si des pleurs sont détectés ou 0 si aucun n'est détecté).
  * Température : si < 15 °C ou >= 25 °C, le parent reçoit l'information que l'enfant a trop chaud ou trop froid. Les mises à jour sont périodiques.
  * Chute détectée (mouvement/chute ou choc sonore suivi d'un calme puis de pleurs). Cela envoie une alarme au micro:bit parent.
* Afficher le nombre de biberons sur l'enfant : appuyer sur le bouton B.