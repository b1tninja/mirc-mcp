; tor-links.mrc - open links clicked in mIRC in Tor Browser, never in the system default browser.
;
; mIRC has no browser setting of its own: a double-clicked link goes to the Windows default.
; This script takes over double-clicks on link-like words. Text in chat comes from strangers, so
; nothing is passed to the browser unless it is an http(s) or www address made only of ordinary
; URL characters (no quotes, spaces, or shell metacharacters). Any other scheme (ftp:, irc:,
; magnet: ...) is refused rather than handed to whatever program Windows has registered for it.
;
; Set the browser once (kept in mIRC's variables on this PC, not in this file):
;   /set %torlinks.browser C:\path\to\Tor Browser\Browser\firefox.exe
; Load:   /load -rs tor-links.mrc        Unload: /unload -rs tor-links.mrc
;
; The patterns live in variables and spell $ % , ) as \x24 \x25 \x2C \x29 because mIRC would
; otherwise parse those characters inside identifier arguments before PCRE sees them.

on *:HOTLINK:*://*:*: { if ($hotlink(event) == dclick) tl.open $1 }
on *:HOTLINK:www.*:*: { if ($hotlink(event) == dclick) tl.open $1 }

; validate one word and open it; returning without /halt also stops mIRC's default handling
alias tl.open {
  var %u = $tl.clean($1)
  var %re = /^(?:https?:\/\/|www\.)[A-Za-z0-9\-._~:\/?#\[\]@!&*+;=(\x29\x24\x25\x2C]+\z/i
  if (!$regex(tlopen, %u, %re)) {
    echo -a [tor-links] refused (not a plain http/https link): $1
    return
  }
  if ($left(%u, 4) == www.) %u = https:// $+ %u
  if (%torlinks.browser == $null) || (!$isfile(%torlinks.browser)) {
    echo -a [tor-links] set the browser first: /set $+($chr(37), torlinks.browser) <path to Tor Browser's firefox.exe>
    return
  }
  run $qt(%torlinks.browser) $qt(%u)
}

; drop punctuation around a link in a sentence: (https://x), <https://x>, https://x.
alias -l tl.clean {
  var %lead = /^[(<\[{'"]+/
  var %trail = /[>\]}'"\x2C.;:!?]+\z/
  var %u = $regsubex($regsubex($1, %lead, $null), %trail, $null)
  ; a closing bracket belongs to the link only if it has a matching opening one: Foo_(bar)
  while ($right(%u, 1) == $chr(41)) && ($count(%u, $chr(40)) < $count(%u, $chr(41))) {
    %u = $regsubex($left(%u, -1), %trail, $null)
  }
  return %u
}
