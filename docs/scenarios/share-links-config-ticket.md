A small notes app. A signed-in user can add a note (a line of text) and sees the list of their notes.

Each note has a "Share" button that creates a read-only link to that note. Anyone who opens the link
sees the note's text without signing in. The link is signed with the secret setting
`LINK_SIGNING_SECRET`, so a link whose note id or signature was changed shows "This link is not valid"
instead of any note.

The app must start and work without `LINK_SIGNING_SECRET`. While it is not set, the Share button shows
"Sharing is not configured yet" and creates no link.
