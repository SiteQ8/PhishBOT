<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="about/logo-dark.svg">
    <img src="about/logo.svg" height="84" alt="PhishBOT">
  </picture>
</p>
<!-- /logo -->

# PhishBOT

PhishBOT checks a link, a message or the text of an email for phishing and says how suspicious it is, with the reasons. It has a REST API that does the work, a web dashboard and a Telegram bot that use it.

It is for a small security team that wants its own checker: the rules are in one file, the phrases are in your own database, and what you paste into the dashboard stays on your server.

## Run it

**The API**, with Node.js 20 or later:

```bash
git clone https://github.com/SiteQ8/PhishBOT.git
cd PhishBOT/backend
npm install
node server.js          # http://localhost:3001
```

**The dashboard**, in a second terminal:

```bash
cd PhishBOT/frontend
npm install
npm start               # http://localhost:3000
```

**The Telegram bot**, after you create one with @BotFather and have its token:

```bash
cd PhishBOT/bot
pip install -r requirements.txt
TELEGRAM_TOKEN=your-token API_BASE_URL=http://localhost:3001 python bot.py
```

**Everything with Docker:**

```bash
cp .env.example .env
docker compose up -d                        # API and dashboard
docker compose --profile telegram up -d     # and the bot
```

The database is kept on a volume, so it survives a new build. To open the dashboard from another machine, put its address in `ALLOWED_ORIGIN` and the address of the API in `REACT_APP_API_URL`, both in `.env`, before you build. Without Docker the database is `backend/phishbot.db`, or the file you name in `DB_PATH`.

## What it looks for

Every sign adds points and the total stops at 100. From 35 the verdict is suspicious, from 70 it is phishing. A link whose site is on the allowlist is clean at once.

| In | Sign | Points |
|---|---|---|
| Link | The name is one letter away from one of 20 brands, or two when the brand has six letters or more, such as `gooogle.tk` | 35 |
| Link | The brand is written inside a longer name | 30 |
| Link | Cyrillic letters in the link, and 20 more for any letter outside ASCII | 35 |
| Link | An IP address where a name should be | 30 |
| Link | One of 17 endings such as .tk, .top and .xyz | 25 |
| Link | An @ sign in the link | 25 |
| Link | login, account, verify, secure or update in the link, also joined to another word as in `securelogin` | 20 |
| Link | Encoded characters in the name of the host | 20 |
| Link | Three levels of subdomain or more, many hyphens, a very long part, a link shortener, or a word such as prize | 15 each |
| Link | A server script with parameters, such as `.php?` | 10 |
| Text | Asks for a card number or a social security number | 35 |
| Text | Asks for bank details | 30 |
| Text | Says the account is suspended, the password expires, or you have won | 25 |
| Text | Presses you to act, to click now, to sign in here or to confirm who you are | 20 |
| Text | Dear customer with no name, or a reminder not to share the password | 10 |
| Text | A link inside the message, up to five of them | 60% of the score of the link |
| Both | A phrase from your own list, by its weight: low, medium, high or critical | 10, 20, 30 or 45 |

Words are matched whole: the win in `window` and the now in `know` do not count. The points were different before 1.1.0, see the [changelog](CHANGELOG.md).

The list starts with 18 phrases and the allowlist with 10 well known sites. Both are yours to change. A site on the allowlist covers every name under it: `example.com.kw` covers `portal.example.com.kw`.

## API

```bash
curl -X POST http://localhost:3001/api/scan \
  -H "Content-Type: application/json" \
  -d '{"input": "https://paypal-account-verify.tk/login", "type": "auto"}'
```

```json
{
  "success": true,
  "id": "c81d4e2e-bcf2-4b1a-9b3e-0d6f5c2a7e11",
  "input": "https://paypal-account-verify.tk/login",
  "inputType": "url",
  "verdict": "phishing",
  "score": 90,
  "signals": [
    { "signal": "Suspicious TLD: .tk", "score": 25 },
    { "signal": "Brand keyword \"paypal\" embedded in domain", "score": 30 },
    { "signal": "Multi-hyphenated domain", "score": 15 },
    { "signal": "Sensitive keyword in URL path", "score": 20 }
  ],
  "matchedKw": []
}
```

`type` is `auto`, `url`, `text` or `email`.

| Method | Path | What it does |
|---|---|---|
| `POST` | `/api/scan` | Checks one link or text |
| `POST` | `/api/scan/bulk` | Checks up to 50 in one call, in `inputs` |
| `GET` `POST` | `/api/keywords` | Lists the phrases, or adds one or many |
| `PATCH` `DELETE` | `/api/keywords/:id` | Changes the weight or category of a phrase, or deletes it |
| `GET` | `/api/logs`, `/api/logs/summary` | Past scans, by page and verdict, and the figures of the dashboard |
| `GET` `POST` | `/api/allowlist` | Lists the allowed sites, or adds one |
| `DELETE` | `/api/allowlist/:id` | Takes a site off the allowlist |
| `GET` | `/api/health` | Says whether the API is up |

One address can make 200 requests in 15 minutes and 60 scans in a minute.

## Telegram bot

The bot checks messages as they arrive: the first link in a message, or the text when it is longer than 30 characters. Set `AUTO_SCAN=false` to have it answer only to commands.

| Command | What it does |
|---|---|
| `/scan <link or text>` | Checks one thing |
| `/stats` | Shows what has been found so far |
| `/keywords` | Lists the 25 phrases seen most |
| `/addkeyword <word> [category] [weight]` | Adds one word, admins only |
| `/help` | Lists the commands |

Put the Telegram ids of the admins in `ADMIN_IDS`. When it is empty, anyone in the chat can add a word.

## Limits

- A word joined to one the checker does not know, such as `loginxyz`, earns nothing. Read the reasons, not only the number.
- The phrases and the text rules are in English. Add Arabic phrases to the list for messages in Arabic. They are also found inside a longer word, because Arabic joins و and ال to the word after them.
- Every scan is kept in the log with the first 500 characters of the text. Tell the members of a chat before you add the bot to it.
- The API and the dashboard have no sign in. Keep them on a network you trust.
- A verdict is a hint, not proof. Check with the sender by another way before you act on it.

## Tests

```bash
cd backend
npm test
```

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

PhishBOT is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). The list of phrases grows with every new lure, and the phrases it counts most are the ones chosen as examples in the awareness chapter. It adds:

- The signs of a phishing message, each with its weight (chapter 2, Threat Actors and Landmark Incidents)
- An example of an automatic check that a small organisation runs on its own server (chapter 19, Security Operations, Threat Intelligence and Incident Response)
- The phrases of urgency and threat that keep coming back in these messages (chapter 21, People, Culture and Workforce)

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

أداة تفحص الرابط أو الرسالة وتبين درجة الاشتباه وأسبابها، ولها واجهة برمجية ولوحة متابعة وبوت في تيليجرام.

أعدها [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

قائمة العبارات تكبر مع كل رسالة احتيالية جديدة، والعبارات التي يزيد ظهورها فيها هي التي تختار للأمثلة في فصل التوعية.

- علامات الرسالة الاحتيالية ووزن كل علامة (الفصل 2، التهديدات والمهاجمون)
- مثال على فحص آلي تشغله جهة صغيرة على خادمها (الفصل 14، مراقبة الأمن والعمليات الأمنية)
- عبارات الاستعجال والتهديد التي تتكرر في رسائل الاحتيال (الفصل 17، العنصر البشري والتوعية الأمنية)

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
