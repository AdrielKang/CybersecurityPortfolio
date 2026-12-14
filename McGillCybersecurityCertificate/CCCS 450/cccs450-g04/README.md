# cccs450-g04 - Keycloak MFA lab (CCCS 450, Assignment 1)

## Lab Set Up Requirements

* Deployment: Docker (Podman can also be used, but we used Docker)
* Chrome/Edge/Safari; a TOTP app; a passkey authenticator
* Platform: Keycloak
* Image: quay.io/keycloak/keycloak:26.7.4 (see config/version.txt)

## 1\. Create relevant directories for logs

```

mkdir -p \~/cccs450-g04
cd \~/cccs450-g04
mkdir config logs screenshots diagram

```

## 2\. Verify the runtime and pull the image

```

docker --version
docker run --rm hello-world
docker pull quay.io/keycloak/keycloak:26.7.4

```

## 3\. Start the server (localhost only)

```

docker run -d --name kc-g04   
-p 127.0.0.1:8080:8080   
-v kc-g04-data:/opt/keycloak/data   
-e KC\_BOOTSTRAP\_ADMIN\_USERNAME=admin   
-e KC\_BOOTSTRAP\_ADMIN\_PASSWORD=Lab-Admin-Only-2026   
quay.io/keycloak/keycloak:26.7.4   
start-dev --log-level=info,org.keycloak.events:debug

```



## 4\. Record the version

```

docker exec kc-g04 /opt/keycloak/bin/kc.sh --version > config/version.txt
docker image inspect quay.io/keycloak/keycloak:26.7.4 --format "{{.Id}}" >> config/version.txt

```



## 5\. Import the realm configuration

* http://localhost:8080/admin -> Manage realms -> Create realm -> Resource file -> config/cccs450-g07-realm-export.json -> Create
* Realm name: cccs450-g04
* Group name: cccs450-g04



## 6\. Recreate the fictious users

* harry.tester, mario.tester (Configure OTP), thomas.tester (Webauthn Register Passwordless)

## 7\. Run the tests T1-T6

* Protected resource: http://localhost:8080/realms/cccs450-g04/account
* Results: test-results.csv

## 8\. Stop / restart / remove

docker stop kc-g07 ; docker start kc-g07
docker rm -f kc-g07 \&\& docker volume rm kc-g07-data

