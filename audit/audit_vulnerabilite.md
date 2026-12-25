# Rapport d'audit de sécurité – DemosVote

**Projet :** DemosVote – Vote Décentralisé et Transparent sur la Blockchain
**Contrat audité :** `DemosVote_vulnerable.sol`
**Langage :** Solidity 0.8.20
**Type d'audit :** Audit manuel de sécurité des Smart Contracts
**Phase :** Étape 1 – Audit manuel et classification des vulnérabilités

---

# 1. Introduction

Dans le cadre du projet DemosVote, un système de vote électronique décentralisé basé sur la technologie Blockchain et les Smart Contracts, nous avons réalisé un audit manuel du contrat intelligent `DemosVote_vulnerable.sol`.

L'objectif de cet audit est d'analyser le code source afin d'identifier les vulnérabilités susceptibles de compromettre la sécurité, l'intégrité et la transparence du processus électoral.

Le contrat permet notamment de créer un scrutin, d'inscrire des électeurs, d'enregistrer leurs votes, de consulter les résultats et de clôturer le processus électoral.

Cependant, le code fourni contient volontairement plusieurs failles de sécurité. Notre travail consiste à examiner les différentes fonctions, à identifier les problèmes, à déterminer leur emplacement, à évaluer leur niveau de sévérité et à analyser leurs impacts potentiels.

Les vulnérabilités identifiées sont présentées sous forme de fiches détaillées, en précisant leur catégorie, leur emplacement dans le code, leur description, leurs conséquences et leur référence OWASP Smart Contract Top 10.

---

# 2. Analyse détaillée des vulnérabilités

## F1 – Absence de contrôle d'accès aux fonctions administratives

**Catégorie :** Contrôle d'accès (Access Control)
**Sévérité :** Critique
**Référence OWASP :** SC01 – Access Control Vulnerabilities

### Emplacement dans le code

Les fonctions concernées sont :

- `creerScrutin()` – lignes 42 à 58
- `cloturerScrutin()` – lignes 59 à 72
- `prolongerVote()` – lignes 73 à 75
- `inscrireElecteur()` – lignes 80 à 84
- `desinscrireElecteur()` – lignes 85 à 87
- `modifierAdministrateur()` – lignes 126 à 128
- `annulerScrutin()` – lignes 129 à 130

### Description du problème

Le contrat définit une variable publique `administrateur` destinée à identifier le compte ayant les privilèges administratifs.

Cette variable est initialisée dans le constructeur :

```solidity
address public administrateur;

constructor() {
    administrateur = msg.sender;
}
```

Cependant, les fonctions administratives ne vérifient jamais si l'appelant correspond à l'adresse de l'administrateur enregistré.

Aucune instruction `require(msg.sender == administrateur)` ni aucun modificateur de contrôle d'accès n'est utilisé pour protéger ces fonctions.

Par conséquent, n'importe quel utilisateur peut exécuter des opérations normalement réservées à l'administrateur.

### Impact potentiel

Cette vulnérabilité permet à un utilisateur malveillant de :

- Créer ou remplacer un scrutin.
- Inscrire ou désinscrire des électeurs.
- Clôturer prématurément le scrutin.
- Modifier la date de fin du vote.
- Modifier l'adresse de l'administrateur.
- Annuler le scrutin sans autorisation.

Cette situation compromet directement la gestion administrative et la fiabilité du processus électoral.

### Conclusion de la faille

L'absence de vérification des permissions constitue une vulnérabilité critique, car les opérations sensibles du contrat peuvent être exécutées par n'importe quelle adresse Blockchain.

---

## F2 – Remplacement non autorisé d'un scrutin existant

**Catégorie :** Intégrité des données / Logique métier
**Sévérité :** Critique
**Référence OWASP :** SC02 – Business Logic Vulnerabilities

### Emplacement dans le code

Fonction : `creerScrutin()` – lignes 42 à 58

Extrait concerné :

```solidity
scrutin.question = question;
scrutin.options = options;
scrutin.dateDebut = block.timestamp;
scrutin.dateFin = block.timestamp + dureeHeures * 1 hours;
scrutin.estActif = true;
scrutin.createur = msg.sender;
```

### Description du problème

La fonction `creerScrutin()` permet de créer un nouveau scrutin en modifiant directement les informations stockées dans la structure `scrutin`.

Cependant, aucune condition ne vérifie si un scrutin est déjà actif avant d'autoriser sa création.

Ainsi, un nouvel appel à cette fonction peut remplacer les informations d'un scrutin actuellement en cours, sans tenir compte de son état précédent.

De plus, les compteurs des résultats sont réinitialisés pour les options du nouveau scrutin :

```solidity
for (uint i = 0; i < options.length; i++) {
    resultats[i].nombreVotes = 0;
}
```

Cette opération peut entraîner une perte des résultats précédemment enregistrés pour les options correspondantes.

### Impact potentiel

Un utilisateur peut :

- Remplacer la question d'un scrutin en cours.
- Modifier les options proposées aux électeurs.
- Modifier les dates de début et de fin.
- Réinitialiser certains compteurs de votes.
- Réactiver un scrutin précédemment clôturé.

Cette situation peut rendre les résultats incohérents et compromettre l'intégrité du processus électoral.

### Conclusion de la faille

Le contrat ne protège pas suffisamment les informations d'un scrutin existant. Il est donc possible de remplacer un scrutin sans respecter son cycle de vie normal.

---

## F3 – Absence de validation des paramètres lors de la création d'un scrutin

**Catégorie :** Initialisation / Validation des entrées
**Sévérité :** Élevée
**Référence OWASP :** SC05 – Input Validation

### Emplacement dans le code

Fonction : `creerScrutin()` – lignes 42 à 58

Extrait concerné :

```solidity
function creerScrutin(
    string memory question,
    string[] memory options,
    uint dureeHeures
) public {
```

### Description du problème

La fonction `creerScrutin()` accepte directement les paramètres fournis par l'appelant sans effectuer de validation suffisante des données reçues.

Aucune vérification ne garantit que :

- La question du scrutin n'est pas vide.
- Le tableau des options contient au moins deux choix.
- Les options ne sont pas des chaînes vides.
- La durée du scrutin est strictement positive.
- Le nombre d'options reste raisonnable.

Par conséquent, le contrat peut accepter des données incorrectes ou incomplètes lors de la création d'un scrutin.

Un cas particulier apparaît lorsque le tableau des options est vide. Dans ce cas, la fonction `cloturerScrutin()` essaiera d'accéder à `scrutin.options[0]`, ce qui provoquera une erreur d'exécution et empêchera la clôture normale du scrutin.

### Impact potentiel

Cette vulnérabilité peut entraîner :

- La création de scrutins sans question.
- La création de scrutins sans options.
- La création de scrutins avec une seule option.
- La création de scrutins avec une durée nulle.
- Des erreurs lors de la clôture et du calcul du résultat final.
- Une consommation inutile de ressources lors du traitement d'un nombre excessif d'options.

### Conclusion de la faille

L'absence de validation des paramètres permet l'enregistrement de données incorrectes et peut provoquer des dysfonctionnements dans les différentes étapes du processus électoral.

---

## F4 – Modification non contrôlée de la date de clôture du scrutin

**Catégorie :** Contrôle d'accès / Logique métier
**Sévérité :** Critique
**Référence OWASP :** SC01 – Access Control Vulnerabilities / SC02 – Business Logic Vulnerabilities

### Emplacement dans le code

Fonction : `prolongerVote()` – lignes 73 à 75

Extrait concerné :

```solidity
function prolongerVote(uint nouvellesHeures) public {
    scrutin.dateFin = block.timestamp + nouvellesHeures * 1 hours;
}
```

### Description du problème

La fonction `prolongerVote()` permet de modifier la date de fin du scrutin en fonction du nombre d'heures fourni par l'appelant.

Cependant, elle ne contient aucune vérification concernant :

- L'identité de l'appelant.
- L'état actuel du scrutin.
- Le dépassement de la date de clôture initiale.
- La limite maximale de prolongation autorisée.
- La cohérence de la nouvelle date avec les règles du scrutin.

De plus, la fonction calcule la nouvelle date à partir de `block.timestamp` au lieu de vérifier et de prolonger la date de fin existante selon une règle définie.

### Impact potentiel

Un utilisateur malveillant peut :

- Modifier la date de fin sans autorisation.
- Prolonger le scrutin autant de fois qu'il le souhaite.
- Réactiver indirectement la possibilité de voter après la date initialement prévue, si le scrutin est toujours actif.
- Modifier les conditions temporelles du scrutin au détriment des autres participants.

Cette situation compromet le respect du calendrier électoral et peut permettre une manipulation de la période de vote.

### Conclusion de la faille

La fonction ne garantit ni l'autorisation de son appelant ni le respect des conditions temporelles du scrutin. La date de clôture peut donc être manipulée librement.

---

## F5 – Divulgation publique de l'identité et du choix des électeurs

**Catégorie :** Confidentialité des données
**Sévérité :** Élevée
**Référence OWASP :** SC02 – Business Logic Vulnerabilities (correspondance indicative)

### Emplacement dans le code

Structure `Electeur`&#x20;

Mapping public&#x20;

Événement `VoteExprime`&#x20;

Extraits concernés :

```solidity
struct Electeur {
    bool estInscrit;
    bool aVote;
    uint voteChoisi;
}
```

```solidity
mapping(address => Electeur) public electeurs;
```

```solidity
event VoteExprime(address compte, uint indexOption);
```

### Description du problème

Le contrat stocke directement l'adresse Blockchain de chaque électeur ainsi que son choix de vote dans la structure `Electeur`.

Le mapping `electeurs` est déclaré public, ce qui permet à n'importe quel utilisateur de consulter les informations associées à une adresse.

En outre, chaque vote déclenche l'événement `VoteExprime`, qui contient explicitement l'adresse de l'électeur et l'index de l'option choisie.

Les événements émis sur la Blockchain sont publiquement consultables et peuvent être analysés par des observateurs externes.

Ainsi, le contrat assure la transparence du comptage, mais ne protège pas le secret du vote individuel.

### Impact potentiel

Cette vulnérabilité peut permettre :

- D'identifier le choix effectué par un électeur.
- D'associer une adresse Blockchain à une préférence de vote.
- D'exercer des pressions sur certains électeurs.
- De compromettre la confidentialité du processus électoral.

### Conclusion de la faille

Le contrat ne garantit pas le secret du vote. La publication des informations individuelles peut compromettre la confidentialité des électeurs, même si les résultats globaux restent vérifiables.

---

## F6 – Désinscription d'un électeur après son vote

**Catégorie :** Intégrité des données / Logique métier
**Sévérité :** Moyenne
**Référence OWASP :** SC02 – Business Logic Vulnerabilities

### Emplacement dans le code

Fonction : `desinscrireElecteur()` – lignes 85 à 87

Extrait concerné :

```solidity
function desinscrireElecteur(address compte) public {
    delete electeurs[compte];
}
```

### Description du problème

La fonction `desinscrireElecteur()` utilise l'instruction `delete` pour supprimer complètement les informations associées à un électeur dans le mapping `electeurs`.

Cette instruction supprime notamment :

- Son statut d'inscription (`estInscrit`).
- Son statut de participation (`aVote`).
- Son choix enregistré (`voteChoisi`).

Cependant, aucune vérification ne permet de déterminer si l'électeur a déjà exprimé son vote avant sa désinscription.

De plus, la suppression de ses informations ne provoque aucune modification des compteurs de résultats ni du compteur global `totalVotes`.

### Impact potentiel

Lorsqu'un électeur est désinscrit après avoir voté :

- Son inscription est supprimée.
- Son historique individuel de vote stocké dans le mapping est effacé.
- Son vote reste comptabilisé dans les résultats.
- Les informations individuelles et les résultats globaux deviennent moins cohérents du point de vue de la traçabilité.

Cette situation peut compliquer la vérification de l'historique des votes et l'audit du processus électoral.

### Conclusion de la faille

La fonction ne prend pas en compte le statut de participation de l'électeur avant sa suppression. Elle peut donc entraîner une incohérence entre les données individuelles des électeurs et les résultats du scrutin.

---

# 3. Synthèse des vulnérabilités identifiées

Le tableau suivant présente un résumé des six vulnérabilités identifiées lors de l'audit manuel.

| ID | Vulnérabilité                                             | Fonction concernée          | Sévérité | Catégorie                         |
| -- | --------------------------------------------------------- | --------------------------- | -------- | --------------------------------- |
| F1 | Absence de contrôle d'accès aux fonctions administratives | Fonctions administratives   | Critique | Contrôle d'accès                  |
| F2 | Remplacement non autorisé d'un scrutin                    | `creerScrutin()`            | Critique | Intégrité / Logique métier        |
| F3 | Absence de validation des paramètres                      | `creerScrutin()`            | Élevée   | Validation des entrées            |
| F4 | Modification non contrôlée de la date de clôture          | `prolongerVote()`           | Critique | Contrôle d'accès / Logique métier |
| F5 | Divulgation publique du choix des électeurs               | `electeurs` / `VoteExprime` | Élevée   | Confidentialité                   |
| F6 | Désinscription d'un électeur après son vote               | `desinscrireElecteur()`     | Moyenne  | Intégrité / Logique métier        |

---

# 4. Conclusion générale de l'audit

L'audit manuel du Smart Contract `DemosVote_vulnerable.sol` a permis d'identifier six vulnérabilités importantes pouvant affecter la sécurité et le bon fonctionnement du système de vote électronique.

Les problèmes les plus critiques concernent l'absence de contrôle d'accès aux opérations administratives, la possibilité de remplacer un scrutin existant et la modification non contrôlée de la date de clôture.

L'analyse a également révélé des insuffisances dans la validation des paramètres de création, la protection de la confidentialité des électeurs et la gestion de leur désinscription après participation.

Ces vulnérabilités montrent que le contrat, dans son état actuel, ne garantit pas suffisamment les propriétés essentielles d'un système de vote électronique sécurisé, notamment l'intégrité, la confidentialité et le respect des règles électorales.

La prochaine étape du projet consistera à développer un contrat attaquant, nommé `DemosVote_Attaquant.sol`, afin de démontrer concrètement l'exploitation de chacune des vulnérabilités identifiées.

Les résultats obtenus permettront ensuite de concevoir une version sécurisée du contrat, tout en conservant les fonctionnalités métier initialement prévues.

---

**Fin du rapport d'audit manuel – DemosVote**
