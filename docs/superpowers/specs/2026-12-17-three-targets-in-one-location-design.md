# Publishing: one location, three targets shown

## Changed on 2026-12-17: no switches

The owner used the first build and removed the switches: a location always takes all three (the
catalogue, the Nuclei templates and the security data), and to stop publishing to a location it is
removed. Every button that publishes reads "Publish", and the header has "Publish all". Migration
0034 drops the three switch columns. The passages below about switches describe the first build.

Short design. It changes how `2026-12-08-publish-targets-design.md` and the two designs that
added a switch to a target (the Nuclei templates, the security data) show and switch what is
pushed. What is pushed, where in the bucket, and every guarantee of a push stand.

## Why

The owner opened the Publishing page (2026-12-17) to push the security data and did not find
how: the push button of a kind appears only after a checkbox inside the target's edit sheet is
ticked, and "Push to this target" switches all three kinds at once. His words: "these all should
be targets that use same s3 base path. Shown as a separate targets". What is pushed to a bucket
is three things with three states; the page should show three things.

## Decided by the owner (2026-12-17)

- One stored location, three targets shown ("three targets shown"): the location (name,
  endpoint, bucket, region, prefix, keys) is entered once; under it the page lists **Catalogue**,
  **Nuclei templates** and **Security data**, each with its own switch, state, error and push
  button. The three checkboxes leave the sheet.
- "Push to this target" becomes the catalogue's own switch: templates or security data can be
  pushed while the catalogue is off.

## Not wanted

- Three stored targets with a bucket and keys each (keys entered three times, the shared path
  kept in step by hand).
- Three rows under a master switch (a "separate target" that cannot be on by itself).
- A switch that deletes anything in a bucket, or that starts a push nobody asked for when the
  service is upgraded.

## Approaches

- **A. One stored location, three targets shown, each switched by itself (chosen by the owner).**
  The stored row stays one for a location; the page and the switches change.
- **B. Three rows, the master switch stays.** Least work; misleading.
- **C. Three stored targets.** Lets the security data go to another bucket; it is the opposite of
  "same S3 base path".

## What is built

### The switches

- A location keeps its one row (`publish_targets`) and its three switches: `enabled` (now: the
  catalogue is pushed), `nuclei`, `security`. Each is on or off by itself. The templates are
  pushed to every location whose `nuclei` is on, the security data to every location whose
  `security` is on, whatever `enabled` says.
- Unchanged and still by `enabled` alone: the catalogue's pushes, and the first make's wait for a
  target's check (it reads the catalogue's pointer).
- Unchanged and by the location, whatever its switches: the refusal of a backup into a publish
  target's bucket; "enter the keys again"; removal (all three stop, nothing is deleted).
- **The upgrade** (a migration): a location that is off today pushes nothing, so its `nuclei` and
  `security` are set off with it (`… SET nuclei = false, security = false WHERE NOT enabled`).
  Nothing starts being pushed because of the upgrade. *(my call; the cost: switching such a
  location's catalogue on later no longer brings its templates back with it.)*
- **A new location starts with all three off** *(my call)*: saving the keys pushes nothing; each
  target is switched on in its row.
- **A switch is its own request** *(my call)*: one request switches one kind of one location, in
  one statement, and switching on starts that kind's push in the background (as ticking the box
  and saving does today). The location's sheet no longer sends or changes a switch; an edit of
  the location keeps all three as stored, and starts a push of each kind that is on, as a save
  does today for the catalogue and the templates.
- The refusals of the push buttons follow: "Publish templates now" and "Publish security data
  now" are refused only when their own switch is off.
- Switching off, as today: the pushes of that kind stop, nothing is deleted in the bucket, and
  what the location holds of it stays in the database and on the page.

### The page

```
Targets

pulsarcatalog-dev                                              [Edit] [Remove…]
https://<account>.r2.cloudflarestorage.com · catalog-dev/ · region auto

  Catalogue         (on)   Holds version 20, the newest; pushed 11.12.2026 23:46     [Push now]
  Nuclei templates  (off)  Templates: off
  Security data     (on)   Set of 17.12.2026 14:05 (149 parts, 152 MB), pushed 14:06
                           · parts checked 14:06                       [Publish security data now]
```

- A location is a block: its name, place and the badge "Enter the keys again" on top, with Edit
  and Remove; under it three rows, always all three, in this order.
- A row has the kind's name, its switch, its state lines (the ones the page has today for that
  kind, its error in red) and its push button, which shows only while the kind is on.
- A kind that is off says so, and says what the location still holds of it ("Security data:
  off. The target still holds the set of …; newer sets do not reach it."). Today that sentence
  shows only when the whole target is off, and a location with the box unticked shows nothing.
- **Switching on the templates or the security data asks first** *(my call)*: a confirmation
  carrying today's note of that checkbox (what is written to the bucket, what the key must be
  allowed to do), with "Switch on". The notes leave the sheet with the checkboxes. The catalogue
  switches on, and every kind switches off, without a question.
- The sheet (Add, Edit) has the name, the endpoint, the bucket, the region, the prefix and the
  two keys, and nothing else.
- The buttons on top: "Push to all" (the catalogue), "Publish templates to all", and new
  *(my call)* "Publish security data to all" (the API has it; the page did not), each disabled
  when no location has that kind on.
- Texts that speak of a target being "off" or "switched off" say which kind: for example the
  first make's line becomes "switch its catalogue off or remove it". The removal's text names
  `v1/security/` too.

### Also changed

- The tests that pin the master switch, the form with its checkboxes and the body of a save.
- The operator's notes (`deploy/README.md`): the passages on a target being on or off and on the
  two boxes. The three older designs get one line each pointing here; they are not rewritten.

## Left to the builder

- The route and body of the switch's request, and whether the save's body refuses or ignores a
  switch sent by an old page.
- The names in the API's answer (it may keep `enabled`, `nuclei.on`, `security.on`).
- The look of the switch and of the block, within the admin's components.
