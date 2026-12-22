# Changelog

## 1.1.0, 22 December 2026

Links and messages can score lower than before, because parts of words no longer count. Older scans in the log keep the score they had.

- The allowlist works for sites under .com.kw, .gov.kw, .co.uk and the like, and refuses an ending that belongs to everybody
- The levels of a name are counted above the site, so `www.portal.example.com.kw` no longer counts as deeply nested
- Words are matched whole, in links, in messages and in your own list of phrases. In a link they also count when they are joined to another word, as in `securelogin`
- `pineapple` and `purchase` no longer count as apple and chase, and a brand of five letters or fewer allows one wrong letter, not two
- An IP address counts only in the place of the name, not in the path
- The points shown for a link inside a message are the points it adds
- In Docker the database is on the volume. It was inside the container before and was lost with it
- A phrase or a site that you delete from the lists it came with does not come back after a restart
- The dashboard shows the time of a scan in your own time zone, and starts on Windows too

## 1.0.0

First version: the API, the dashboard and the Telegram bot.
