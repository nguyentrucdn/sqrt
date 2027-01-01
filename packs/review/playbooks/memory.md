title: memory mistakes
classes: G1 G2 G3
mode: both
files: (?i)\.(c|cc|cpp|cxx|h|hh|hpp|m|mm|zig)$|\.rs$|\.(pyx|go)$
words: memcpy|strcpy|sprintf|malloc|realloc|free\(|alloca|gets\(|new |delete |unsafe|recv\(|fread|@ptrCast
---
Find memory mistakes that outside data can trigger.

Start where the program reads data from a file, network or user: parsers, decoders, packet and header handling. Then follow sizes and pointers:
- G1: a length from the data is used to copy or index without comparing it with the real size; off by one; a fixed buffer filled by an unbounded copy
- G2: memory used after it is freed, freed twice on an error path, or kept by a callback
- G3: sizes that are multiplied, added or narrowed before an allocation or a comparison; signed values used as sizes

In Rust and Go, look only at unsafe code and at calls into C.

Report only when outside data can reach the line, and name the path. Quote the line that does the access or the wrong check.
