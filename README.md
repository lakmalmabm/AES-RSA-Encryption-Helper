# CryptoPlugin

Go-based Android plugin providing AES-256-GCM and RSA-OAEP encryption via `gomobile bind`.

## Functions

- `AESEncrypt` / `AESDecrypt` — symmetric string encryption
- `AESEncryptFile` / `AESDecryptFile` — symmetric file encryption
- `RSAGenerateKeyPair` — 2048-bit RSA key generation (PEM)
- `RSAEncrypt` / `RSADecrypt` — asymmetric encryption

## Build

```bash
go install golang.org/x/mobile/cmd/gomobile@latest
gomobile init
gomobile bind -target android -androidapi 21 -o CryptoPlugin.aar ./cryptoplugin
```

## Android Usage

Drop `CryptoPlugin.aar` into `app/libs/` and add to `build.gradle`:

```groovy
dependencies {
    implementation fileTree(dir: 'libs', include: ['*.aar'])
}
```

```kotlin
import cryptoplugin.Cryptoplugin

val encrypted = Cryptoplugin.aESEncrypt("hello", "my-key")
val decrypted = Cryptoplugin.aESDecrypt(encrypted, "my-key")
```
