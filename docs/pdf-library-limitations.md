# The PDF library and its limits

`pdf-rfc3161` reads and writes PDFs with
[`@cantoo/pdf-lib`](https://github.com/cantoo-scribe/pdf-lib) (MIT license). Its version is
pinned exactly in `packages/core/package.json` and `packages/tests/package.json`. Releases up to
0.4.4 used `pdf-lib-incremental-save`. The package is used unmodified: a patch at install time
would not reach the users of the published `pdf-rfc3161`.

`html-entities` is a dependency of ours only because the library asks for it as a peer.

This page says what the library does not do, what our own code does instead, and what remains
the task of the application.

## Intended input

`pdf-rfc3161` adds timestamps to PDFs. It is not a sanitizer, a repair tool or a security
gateway for hostile files. Signing expects a structurally valid PDF. It appends an update and
never changes the existing bytes.

The limits below stop small files from causing unbounded work. **They are not a sandbox.** Time
and memory still grow with the size of the file, parsed objects take many times the memory of
their bytes, and the library keeps every distinct name and object reference until the process
ends. If strangers can upload files to your service:

- Set `maxSize` as low as your documents allow.
- Run the work in a process or container with limits for memory, CPU time and the number of
  parallel jobs, and restart long-lived workers from time to time.
- Do not rewrite a signed PDF to make it harmless. That breaks its signatures. Inspect a copy.

## Writing an update

`appendUpdate()` in `packages/core/src/pdf/internals.ts` is the only way in which core writes a
PDF. It uses the library's writers directly:

- **`saveIncremental` is not used.** It decodes the `/Metadata` stream of the catalog without a
  limit, where a file of 195 KB took about 400 MB. It refuses PDF/A-1 files with cross-reference
  streams. It also takes the format of the cross-reference section from the PDF version.
- **The format follows the last revision.** macOS Preview refuses a file in which a table and a
  cross-reference stream point at each other, and so does strict Ghostscript.
  `applyLastRevisionXrefFormat()` looks at the section that the last `startxref` names. If that
  is unreadable, it writes a table, as 0.2.0 did.
- **Text before the header is left out.** Positions count from the header (ISO 32000-2, 7.5.2), and
  Acrobat applies this to `/ByteRange`, too. The library's writer and Poppler count from the
  first byte, so no file with such text is valid everywhere. See `packages/core/src/pdf/header.ts`.
- **`/Size` is corrected.** The library's table writer lowers it by one if the highest object is
  not part of the update. A reader may then ignore that object. See `TableUpdateWriter`.
- **New objects get free numbers.** `restoreLargestObjectNumber()` searches the bytes of the file
  for object headers and the objects for references. The library knows only the objects that it
  could read, so it could give a new object the number of a damaged one, or one that an old
  reference already names. `checkedRegister()` and `assertIncrementalWriterHeadroom()` refuse
  numbers that are not exact.
- **The signature dictionary is written as fixed bytes.** The library would compress it into an
  object stream, and then `/ByteRange` and `/Contents` would have no place in the file.
- **Encrypted files stay encrypted.** The library removes the encryption of a file that it has
  decrypted, and an update must not do that.

## Reading a file

`loadPdfDocument()` in `packages/core/src/pdf/load.ts` is the only place where core reads a PDF.
It runs the library's parser, which goes through the whole file and takes every object that it
finds, also old and unused ones. It does not start at the cross-reference section. Core changes
some methods of its own parser instance, never the shared prototype.

`load.ts` changes what is read:

- It decrypts objects while they are read.
- It decodes object streams itself, with a limit.
- It keeps only the dictionary of a cross-reference stream. The library would list all entries,
  and the file says how many there are.
- It refuses an object without an end, as the old library did. This one drops such an object and
  loads the rest, but usually the file is a partial download.
- It refuses an object that ends before it starts, because of a negative `/Length`. The library
  reads it again forever.

`parser-guards.ts` limits the work:

| Guard                   | Without it                                                                     |
| ----------------------- | ------------------------------------------------------------------------------ |
| `PdfWorkBudget.read`    | The same bytes are read again and again, for minutes                           |
| `PdfWorkBudget.decode`  | A small compressed stream expands without a limit                              |
| `skipTextQuickly`       | 1 MB of text or numbers between two objects takes many seconds                 |
| `readStringsInOnePiece` | A string of 9 KB, compressed, takes over 400 MB                                |
| `limitNames`            | The same for a name, which is also kept until the process ends                 |
| Views, not copies       | A file of 8 KB in which 400 objects share one stream takes 2.7 GB              |
| `readNumbersInOnePiece` | One line on the console for every number that is too large                     |
| `findStreamEndsQuickly` | A stream of 100 MB takes 11 seconds if its length is in another object         |
| `skipCommentsQuickly`   | Versions after 2.11.1: a comment of 160 KB with only digits takes many seconds |
| `findTrailersQuickly`   | Versions after 2.11.1: a file with 16,000 trailers takes several seconds       |

One load may read 16 MiB plus 32 times the size of the file, and decode 8 MiB plus 16 times the
size. An ordinary file needs less than ten times its size. Beyond that, the caller gets
`PDF_ERROR`. An update of the LTV data has a budget of its own. A compressed list of numbers
stays within the budget and is still costly: 8 MB of decoded numbers take about 480 MB.

The search for the first page visits each node of the page tree only once, because the file can
repeat nodes or form a circle.

## Changing the version

The guards use private methods of the parser, which is why the version is pinned exactly. If an
update renames one, the tests fail. The code works with 2.11.1 and with the development version
of December 2026 (commit `5144ed36`).

1. Test another build before installing it:

    ```bash
    cd packages/tests
    PDF_LIBRARY=/path/to/@cantoo/pdf-lib/es/index.js npx vitest run
    ```

    `pdf-library-parity.test.ts` and `pdf-library-parity.property.test.ts` compare our loader
    with the library's own `load()`. `pdf-library-save.test.ts` and
    `incremental-save-chain.test.ts` check what the writers produce.

2. See which guards the new version needs:

    ```bash
    pnpm --filter pdf-rfc3161-tests check:parser-guards [/path/to/@cantoo/pdf-lib/es/index.js]
    ```

    This reads the samples of `packages/tests/test/utils/hostile-pdfs.ts` with the library alone,
    in a process with limits. It only reports. A guard that is no longer needed may be removed,
    and its sample should stay in the tests. The check never blocks an update.

3. Look at the output in Adobe Acrobat Reader, see
   [manual-acrobat-validation.md](manual-acrobat-validation.md). No automatic check replaces it.

The search for free object numbers, the correction of `/Size` and the format of the
cross-reference section are not guards. Keep them, whatever the library does.

## How a timestamp is bound to the file

After loading, `signed-revision.ts` checks the `/ByteRange` of each timestamp against the bytes
of the file:

- It starts at offset zero and leaves out exactly one hexadecimal string with its delimiters.
  That string is the timestamp's `/Contents`.
- It ends at the end of the file, or directly after an earlier `%%EOF` and white space.

`load.ts` remembers where the parser read each long hexadecimal string. The gap must be the
place of the `/Contents` that is current now, so a later update cannot replace the signature
dictionary by a copy with another reason or location.

The check does not follow cross-reference sections and does not say what an update changed. It
does not have to: the token contains a hash of all other bytes in the range. Anything after the
range, whether it is an update or stray text, only means that `coversWholeDocument` is `false`.
`signed-revision.test.ts`, `byte-range-geometry.test.ts` and
`timestamp-reader-base-layouts.test.ts` cover these rules.

The library does not expose raw active offsets or revision ownership, so core cannot prove which
revision an object belongs to. Targeted ByteRange checks do not harden the loader: they run after
it, and look only at the bytes of one signature.

Fields that share one signature value share its token, `/Contents`, nonce and certificate
buffers. Treat them as read-only, and copy them before changing them. Such a value is parsed and
verified once. Verification runs one value after the other, and a budget of 512 MiB, or 32 times
the size of a larger file, limits the bytes that all timestamps of a PDF together can make it
hash. When it is spent, the remaining values get `verified: false`; `archiveTimestamp` warns
about them, or refuses with `strictExistingVerification`.
