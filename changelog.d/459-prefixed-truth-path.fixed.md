- The contamination probe (#459, ADR-129): a truth path with a written
  prefix in front and a note behind it (`./lib/sum.js (sum)`, also with `/`,
  a diff side, a forge URL or the case's `owner/name`) and one with text of
  another script written against it (`lib/sum.jsの丸め`) are hits. Before, such
  an answer was a miss or a refused guess, and the case still counted
  although the model named the fix file. A stored miss of this form is now
  refused when the case is read, naming `probes.hit` or `probes.paths`:
  remove the record and probe the case again.
