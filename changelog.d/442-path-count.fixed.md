- The contamination probe (#442, ADR-126): an entry whose first path is a
  truth path, held with no path character next to it, is a hit whatever
  follows it. Before, words with a dot or a slash in a note behind the path
  (`Math.round`, `e.g.`, `and/or`) counted as paths, an answer with more
  than 5 was refused, and the case still counted although the model named
  the fix file. A list of more than 5 paths with the truth path first in no
  entry is still refused.
