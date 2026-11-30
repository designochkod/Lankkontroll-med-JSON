# Länkkontroll med JSON
Ett säkert, snabbt och WCAG-anpassat PHP 8.5-verktyg som läser in en lista med webbadresser från en lokal JSON-fil (`urls.json`), kontrollerar deras HTTP-status parallellt och låter dig kopiera eller uppdatera flyttade länkar direkt i gränssnittet.

![Screenshot av GUI](kontroll.png)

---

## Vad `kontroll.php` gör

Skriptet fungerar som en fristående kontrollpanel i en enda fil utan externa ramverk:

1. **Läser in URL:er från `urls.json`:** Hämtar automatiskt upp till 100 unika webbadresser (stöder både rena listor `["url1", "url2"]` och objekt `{"urls": ["url1", "url2"]}`).
2. **Parallell och stegvis kontroll:**
   * Skickar `HEAD`-anrop parallellt via `curl_multi` för hög prestanda.
   * Om en webbserver blockerar `HEAD`-anrop (`403` eller `405`) görs automatiskt en parallell `GET`-fallback med `Range: 0-0` så att inte hela webbsidan behöver laddas ner.
   * Följer omdirigeringar (`301`, `302`, `303`, `307`, `308`) steg för steg (upp till max 10 hopp) och visar både ursprunglig URL, slutgiltig URL och antal omdirigeringar.
3. **Tydlig statusklassificering:** Delar in länkarna i **Aktiva** (`200–299`), **Flyttade** (omdirigerade) och **Fel / Borttagna** (`404`, `410`, `5xx`, tidsgräns eller blockerade).
4. **Direktåtgärder i gränssnittet:**
   * **Filtrering:** Växla snabbt mellan *Alla*, *Flyttade* och *Fel / Borttagna*.
   * **Kopiera ny URL:** Kopierar slutadressen till urklipp med ett klick.
   * **Ersätt i `urls.json`:** Uppdaterar den gamla URL:en till den nya direkt i `urls.json` på servern.

---

## Säkerhet och tillgänglighet

* **SSRF-skydd & DNS-pinning:** Varje start-URL och varje enskilt omdirigeringssteg (`Location`-header) valideras mot privata och reserverade IP-intervall (t.ex. `127.0.0.1`, `192.168.x.x`, `10.x.x.x`). Den godkända IP-adressen låses till anropet via `CURLOPT_RESOLVE` för att förhindra DNS-rebinding-attacker.
* **Strikt Content-Security-Policy (CSP):** Använder en unik kryptografisk `nonce` vid varje sidladdning istället för `unsafe-inline`.
* **CSRF-skydd & säkert fillås:** Uppdateringar av `urls.json` skyddas med sessionsbunden CSRF-token (`hash_equals`) samt exklusivt fillås (`LOCK_EX`) så att filen inte skadas vid samtidiga anrop.
* **WCAG 2.2 AA-anpassning:** Byggt med semantisk HTML, "Hoppa till huvudinnehåll"-länk, tydliga fokusramar, hög kontrast och `aria-live`-annonsering för skärmläsare.

---

## Systemkrav och installation

* **PHP:** Version 8.1 eller nyare (utvecklat och testat för **PHP 8.5**).
* **Tillägg:** `ext-curl` och `ext-json` aktiverade.
* **Filrättigheter:** Webbservern måste ha läsrättigheter på `kontroll.php` och `urls.json`, samt skrivrättigheter på `urls.json` om funktionen *Ersätt i urls.json* ska användas.

### Kom igång
1. Ladda upp `kontroll.php` och `urls.json` till samma katalog på webbservern.
2. Lägg in de webbadresser du vill övervaka i `urls.json`:
   ```json
   [
     "https://helsingborg.se",
     "https://exempel.se"
   ]
   ```
3. Öppna `kontroll.php` i webbläsaren. *(Rekommendation: Skydda katalogen med HTTP Basic Auth eller ditt CMS:s admininloggning eftersom skriptet kan modifiera `urls.json`.)*

---

## Felsökning och kända kodjusteringar

Om du behöver visa PHP-felmeddelanden direkt på skärmen under utveckling lägger du in följande rader allra överst i `kontroll.php`, direkt efter `declare(strict_types=1);` och **före** `session_start()`:

```php
<?php

declare(strict_types=1);

error_reporting(E_ALL);
ini_set('display_errors', '1');
ini_set('display_startup_errors', '1');

session_start();
```

### Viktigt att tänka på

* **Enbart vid felsökning:** Stäng av visningen igen när du är klar (ändra `'1'` till `'0'` eller ta bort raderna), eftersom felmeddelanden på skärmen kan avslöja interna filsökvägar på servern.
* **Fatala syntaxfel:** Om du råkar ha ett syntaxfel (t.ex. en saknad parentes) i samma fil körs inte `ini_set()`. Då behöver felvisning istället aktiveras i serverns `php.ini` eller `.htaccess`.
* **Kontrollera dessa två rader i koden (PHP 8.5-varningar):**
  * I funktionen `executeBatchRequests()` ska raden för `Location`-header vara:
    ```php
    location = trim(matches[1]);
    ```
    *(och inte `$location = trim($matches);`)*
  * I huvudloopen för omdirigeringar ska kontrollen av statuskoder vara:
    ```php
    if (\$curlErrno === 0 && in_array(\(httpCode, [301, 302, 303, 307, 308], true) &&\)location !== null)
    ```
    *(och inte `in_array($httpCode,, true)`)*
