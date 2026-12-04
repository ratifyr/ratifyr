# Team Notes — signed-in notes with an admin role

Build a small web app called **Team Notes** where signed-in team members share short notes.

## Features

1. **Notes page (every signed-in user).** Shows every note, newest first: its text, its author's name and the time it was created (for example "2:05 PM"). When there are no notes, show "No notes yet".
2. **Add a note (every signed-in user).** A text box and an "Add" button above the list. A note is plain text, 1 to 200 characters; an empty or whitespace-only note shows "Note can't be empty" and adds nothing. The new note's author is the signed-in user.
3. **Delete a note (Admin only).** Each row has a "Delete" button, shown only to users with the Admin role. The delete API refuses anyone without the Admin role.
4. **Admin page (Admin only).** A page at /admin showing "N notes by M authors". Users without the Admin role who open /admin see "You do not have access to this page".

## Data

Notes are stored by the backend API and survive a page reload while the server runs; a real database is not required.

## Out of scope

Editing notes, search, categories, sign-up.
