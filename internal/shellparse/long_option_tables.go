package shellparse

// longOptionTables are the REAL long options of each program on the closed
// list whose option parser accepts a unique prefix of a long option (#5275).
// They exist to decide ambiguity, never to say what a rule cares about: a
// prefix is expanded only when exactly one name here starts with it (see
// LongOptionPrefixes). Which names are worth expanding comes from the shipped
// rules, at run time (policy: ruleOptionNames).
//
// Each table was read from the tool itself on 2026-12-21; the comment above
// it names the tool, version and source. A table that lists MORE names than
// the tool has only makes more prefixes ambiguous, which is the safe side, so
// a table is the union of every build we read (GNU and BSD, git -h, its
// completion helper and its manual). A name missing from a table is the
// unsafe side: refresh a table from the tool, never by hand.
//
// Why each program accepts prefixes:
//   - GNU getopt_long, getopt(3): "Long option names may be abbreviated if
//     the abbreviation is unique or is an exact match for some defined
//     option." coreutils, GNU tar, util-linux and wget parse with it, and so
//     do macOS sort and base64 (FreeBSD sources, getopt_long).
//   - git parse-options, gitcli(7): "many commands allow a long option
//     --option to be abbreviated only to their unique prefix".
//   - bsdtar (libarchive cmdline.c) matches a unique prefix of a long option
//     itself; measured on bsdtar 3.5.3 in #5275.
//
// Shells are not on the list: bash rejects `--rcfil` (`invalid option`).
//
// git is keyed by subcommand, because git resolves a prefix against that
// subcommand's options only (`--har` is reset's --hard; clone also has
// --hardlinks). Only subcommands a shipped rule reads options of are listed;
// a subcommand without a table is never expanded.
var longOptionTables = map[string]string{
	// GNU coreutils 9.1 rm --help (Debian bookworm). macOS rm has no long options.
	"rm": "" +
		"dir force help interactive no-preserve-root one-file-system " +
		"preserve-root recursive verbose version",
	// GNU coreutils 9.1 env --help.
	"env": "" +
		"block-signal chdir debug default-signal help ignore-environment " +
		"ignore-signal list-signal-handling null split-string unset version",
	// GNU coreutils 9.1 install --help.
	"install": "" +
		"backup compare context directory group help mode no-target-directory " +
		"owner preserve-context preserve-timestamps strip strip-program " +
		"suffix target-directory verbose version",
	// GNU coreutils 9.1 touch --help.
	"touch": "" +
		"date help no-create no-dereference reference time version",
	// GNU coreutils 9.1 sort --help, union macOS sort 2.3-Apple (--help, sort(1)).
	"sort": "" +
		"batch-size buffer-size check compress-program debug dictionary-order " +
		"field-separator files0-from general-numeric-sort heapsort help " +
		"human-numeric-sort ignore-case ignore-leading-blanks " +
		"ignore-nonprinting key merge mergesort mmap month-sort numeric-sort " +
		"output parallel qsort radixsort random-sort random-source reverse " +
		"sort stable temporary-directory unique version version-sort " +
		"zero-terminated",
	// GNU coreutils 9.1 base64 --help, union macOS base64 (--help, base64(1)).
	"base64": "" +
		"break decode help ignore-garbage input output version wrap",
	// GNU tar 1.34 --help, union bsdtar 3.5.3 (bsdtar(1)).
	"tar": "" +
		"absolute-names absolute-paths acls add-file after-date anchored " +
		"append atime-preserve auto-compress backup block-number block-size " +
		"blocking-factor bunzip2 bzip bzip2 catenate cd check-device " +
		"check-links checkpoint checkpoint-action chroot clamp-mtime " +
		"clear-nochange-fflags compare compress concatenate confirmation " +
		"create delay-directory-restore delete dereference diff directory " +
		"exclude exclude-backups exclude-caches exclude-caches-all " +
		"exclude-caches-under exclude-from exclude-ignore " +
		"exclude-ignore-recursive exclude-tag exclude-tag-all " +
		"exclude-tag-under exclude-vcs exclude-vcs-ignores extract fast-read " +
		"fflags file files-from force-local format full-time get gid gname " +
		"group group-map gunzip gzip hard-dereference help hfs hole-detection " +
		"ignore-case ignore-command-error ignore-failed-read ignore-zeros " +
		"include incremental index-file info-script insecure interactive " +
		"keep-directory-symlink keep-newer-files keep-old-files label level " +
		"list listed-incremental lrzip lz4 lzip lzma lzop mac-metadata mode " +
		"modification-time mtime multi-volume new-volume-script newer " +
		"newer-mtime newer-mtime-than newer-than no-acls no-anchored " +
		"no-auto-compress no-check-device no-delay-directory-restore " +
		"no-fflags no-ignore-case no-ignore-command-error no-mac-metadata " +
		"no-null no-overwrite-dir no-quote-chars no-read-sparse no-recursion " +
		"no-safe-writes no-same-owner no-same-permissions no-seek no-selinux " +
		"no-unquote no-verbatim-files-from no-wildcards " +
		"no-wildcards-match-slash no-xattrs nodump nopreserve norecurse null " +
		"numeric-owner occurrence old-archive older older-mtime " +
		"older-mtime-than older-than one-file-system one-top-level options " +
		"overwrite overwrite-dir owner owner-map passphrase pax-option " +
		"portability posix preserve-order preserve-permissions quote-chars " +
		"quoting-style read-full-blocks read-full-records read-sparse " +
		"record-size recursion recursive-unlink remove-files restrict " +
		"rmt-command rsh-command safe-writes same-order same-owner " +
		"same-permissions seek selinux show-defaults show-omitted-dirs " +
		"show-snapshot-field-ranges show-stored-names show-transformed-names " +
		"skip-old-files sort sparse sparse-version starting-file " +
		"strip-components suffix tape-length test-label to-command to-stdout " +
		"totals touch transform uid uname uncompress ungzip unlink " +
		"unlink-first unquote update usage use-compress-program utc " +
		"verbatim-files-from verbose verify version volno-file warning " +
		"wildcards wildcards-match-slash xattrs xattrs-exclude xattrs-include " +
		"xform xz zstd",
	// util-linux 2.38.1 mount --help.
	"mount": "" +
		"all bind fake fork fstab help internal-only label make-private " +
		"make-rprivate make-rshared make-rslave make-runbindable make-shared " +
		"make-slave make-unbindable mkdir move namespace no-canonicalize " +
		"no-mtab options options-mode options-source options-source-force " +
		"rbind read-only read-write rw show-labels source target " +
		"target-prefix test-opts types uuid verbose version",
	// util-linux 2.38.1 unshare --help.
	"unshare": "" +
		"boottime cgroup fork help ipc keep-caps kill-child map-auto " +
		"map-current-user map-group map-groups map-root-user map-user " +
		"map-users monotonic mount mount-proc net pid propagation root setgid " +
		"setgroups setuid time user uts version wd",
	// util-linux 2.38.1 setarch --help.
	"setarch": "" +
		"addr-compat-layout addr-no-randomize fdpic-funcptrs help list " +
		"mmap-page-zero read-implies-exec short-inode sticky-timeouts uname-2 " +
		"verbose version whole-seconds",
	// util-linux 2.38.1 setpriv --help.
	"setpriv": "" +
		"ambient-caps apparmor-profile bounding-set clear-groups dump egid " +
		"euid groups help inh-caps init-groups keep-groups nnp no-new-privs " +
		"pdeathsig regid reset-env reuid rgid ruid securebits selinux-label " +
		"version",
	// GNU Wget 1.21.3 --help, plus no-<name> for every name: wget accepts the
	// negation of each boolean option.
	"wget": "" +
		"accept accept-regex adjust-extension append-output ask-password " +
		"auth-no-challenge background backup-converted backups base " +
		"bind-address body-data body-file ca-certificate ca-directory " +
		"certificate certificate-type ciphers compression config " +
		"connect-timeout content-disposition content-on-error continue " +
		"convert-file-only convert-links crl-file cut-dirs debug default-page " +
		"delete-after directory-prefix dns-timeout domains " +
		"exclude-directories exclude-domains execute follow-ftp follow-tags " +
		"force-directories force-html ftp-password ftp-user " +
		"ftps-clear-data-connection ftps-fallback-to-ftp ftps-implicit " +
		"ftps-resume-ssl header help hsts-file http-password http-user " +
		"https-only ignore-case ignore-length ignore-tags include-directories " +
		"inet4-only inet6-only input-file keep-session-cookies level " +
		"limit-rate load-cookies local-encoding max-redirect method mirror " +
		"no-accept no-accept-regex no-adjust-extension no-append-output " +
		"no-ask-password no-auth-no-challenge no-background " +
		"no-backup-converted no-backups no-base no-bind-address no-body-data " +
		"no-body-file no-ca-certificate no-ca-directory no-cache " +
		"no-certificate no-certificate-type no-check-certificate no-ciphers " +
		"no-clobber no-compression no-config no-connect-timeout " +
		"no-content-disposition no-content-on-error no-continue " +
		"no-convert-file-only no-convert-links no-cookies no-crl-file " +
		"no-cut-dirs no-debug no-default-page no-delete-after no-directories " +
		"no-directory-prefix no-dns-cache no-dns-timeout no-domains " +
		"no-exclude-directories no-exclude-domains no-execute no-follow-ftp " +
		"no-follow-tags no-force-directories no-force-html no-ftp-password " +
		"no-ftp-user no-ftps-clear-data-connection no-ftps-fallback-to-ftp " +
		"no-ftps-implicit no-ftps-resume-ssl no-glob no-header no-help " +
		"no-host-directories no-hsts no-hsts-file no-http-keep-alive " +
		"no-http-password no-http-user no-https-only no-if-modified-since " +
		"no-ignore-case no-ignore-length no-ignore-tags " +
		"no-include-directories no-inet4-only no-inet6-only no-input-file " +
		"no-iri no-keep-session-cookies no-level no-limit-rate " +
		"no-load-cookies no-local-encoding no-max-redirect no-method " +
		"no-mirror no-netrc no-output-document no-output-file " +
		"no-page-requisites no-parent no-passive-ftp no-password " +
		"no-pinnedpubkey no-post-data no-post-file no-prefer-family " +
		"no-preserve-permissions no-private-key no-private-key-type " +
		"no-progress no-protocol-directories no-proxy no-proxy-password " +
		"no-proxy-user no-quiet no-quota no-random-wait no-read-timeout " +
		"no-recursive no-referer no-regex-type no-reject no-reject-regex " +
		"no-rejected-log no-relative no-remote-encoding no-remove-listing " +
		"no-report-speed no-restrict-file-names no-retr-symlinks " +
		"no-retry-connrefused no-retry-on-http-error no-save-cookies " +
		"no-save-headers no-secure-protocol no-server-response " +
		"no-show-progress no-span-hosts no-spider no-start-pos " +
		"no-strict-comments no-timeout no-timestamping no-tries " +
		"no-trust-server-names no-unlink no-use-askpass " +
		"no-use-server-timestamps no-user no-user-agent no-verbose no-version " +
		"no-wait no-waitretry no-warc-cdx no-warc-compression no-warc-dedup " +
		"no-warc-digests no-warc-file no-warc-header no-warc-keep-log " +
		"no-warc-max-size no-warc-tempdir no-xattr output-document " +
		"output-file page-requisites password pinnedpubkey post-data " +
		"post-file prefer-family preserve-permissions private-key " +
		"private-key-type progress protocol-directories proxy-password " +
		"proxy-user quiet quota random-wait read-timeout recursive referer " +
		"regex-type reject reject-regex rejected-log relative remote-encoding " +
		"report-speed restrict-file-names retr-symlinks retry-connrefused " +
		"retry-on-http-error save-cookies save-headers secure-protocol " +
		"server-response show-progress span-hosts spider start-pos " +
		"strict-comments timeout timestamping tries trust-server-names unlink " +
		"use-askpass user user-agent verbose version wait waitretry warc-cdx " +
		"warc-dedup warc-file warc-header warc-max-size warc-tempdir xattr",
	// git archive -h and --git-completion-helper-all (Apple Git 2.54.0), union the
	// options git-archive(1) documents.
	"git archive": "" +
		"add-file add-virtual-file exec format list mtime no-add-file " +
		"no-add-virtual-file no-exec no-format no-list no-output no-prefix " +
		"no-remote no-verbose no-worktree-attributes output prefix remote " +
		"verbose worktree-attributes",
	// git clone -h and --git-completion-helper-all (Apple Git 2.54.0), union the
	// options git-clone(1) documents.
	"git clone": "" +
		"also-filter-submodules auto bare branch bundle-uri checkout config " +
		"depth dissociate filter hardlinks init ipv4 ipv6 jobs local mirror " +
		"naked no-also-filter-submodules no-bare no-branch no-bundle-uri " +
		"no-checkout no-config no-depth no-dissociate no-filter no-hardlinks " +
		"no-jobs no-local no-mirror no-naked no-origin no-progress no-quiet " +
		"no-recurse-submodules no-recursive no-ref-format no-reference " +
		"no-reference-if-able no-reject-shallow no-remote-submodules " +
		"no-revision no-separate-git-dir no-server-option no-shallow-exclude " +
		"no-shallow-since no-shallow-submodules no-shared no-single-branch " +
		"no-sparse no-tags no-template no-upload-pack no-verbose origin " +
		"progress quiet recurse-submodules recursive ref-format reference " +
		"reference-if-able reject-shallow remote remote-submodules revision " +
		"separate-git-dir server-option shallow-exclude shallow-since " +
		"shallow-submodules shared single-branch sparse tags template " +
		"upload-pack verbose",
	// git commit -h and --git-completion-helper-all (Apple Git 2.54.0), union the
	// options git-commit(1) documents.
	"git commit": "" +
		"ahead-behind all allow-empty allow-empty-message amend author " +
		"autosquash branch cleanup date dry-run edit file fixup gpg-sign " +
		"include inter-hunk-context interactive literal-pathspecs long " +
		"message no-ahead-behind no-all no-allow-empty no-allow-empty-message " +
		"no-amend no-author no-branch no-cleanup no-date no-dry-run no-edit " +
		"no-file no-fixup no-gpg-sign no-include no-interactive no-long " +
		"no-message no-null no-only no-patch no-pathspec-file-nul " +
		"no-pathspec-from-file no-porcelain no-post-rewrite no-quiet " +
		"no-reedit-message no-reset-author no-reuse-message no-short " +
		"no-signoff no-squash no-status no-template no-trailer " +
		"no-untracked-files no-verbose no-verify null only patch " +
		"pathspec-file-nul pathspec-from-file porcelain post-rewrite quiet " +
		"reedit-message reset-author reuse-message short signoff soft squash " +
		"status template trailer unified untracked-files verbose verify",
	// git config -h and --git-completion-helper-all (Apple Git 2.54.0), union the
	// options git-config(1) documents.
	"git config": "" +
		"add all append blob bool bool-or-int bool-or-str comment default " +
		"edit expiry-date file fixed-value get get-all get-color " +
		"get-colorbool get-regexp get-urlmatch global includes int list local " +
		"name-only no-all no-append no-blob no-comment no-default no-file " +
		"no-fixed-value no-global no-includes no-local no-name-only no-null " +
		"no-regexp no-show-names no-show-origin no-show-scope no-system " +
		"no-type no-url no-value no-worktree null path regexp remove-section " +
		"rename-section replace-all show-names show-origin show-scope system " +
		"type unset unset-all url value worktree",
	// git fetch -h and --git-completion-helper-all (Apple Git 2.54.0), union the
	// options git-fetch(1) documents.
	"git fetch": "" +
		"all append atomic auto auto-gc auto-maintenance deepen depth dry-run " +
		"exec ff-only filter force ipv4 ipv6 jobs keep mirror multiple " +
		"negotiate-only negotiation-tip no-all no-append no-atomic no-auto-gc " +
		"no-auto-maintenance no-deepen no-depth no-dry-run no-filter no-force " +
		"no-jobs no-keep no-multiple no-negotiate-only no-negotiation-tip " +
		"no-porcelain no-prefetch no-progress no-prune no-prune-tags no-quiet " +
		"no-recurse-submodules no-recurse-submodules-default no-server-option " +
		"no-set-upstream no-shallow-exclude no-shallow-since " +
		"no-show-forced-updates no-stdin no-submodule-prefix no-tags " +
		"no-update-head-ok no-update-shallow no-upload-pack no-verbose " +
		"no-write-commit-graph no-write-fetch-head porcelain prefetch " +
		"progress prune prune-tags quiet recurse-submodules " +
		"recurse-submodules-default refetch refmap server-option set-upstream " +
		"shallow-exclude shallow-since show-forced-updates stdin " +
		"submodule-prefix tags unshallow update-head-ok update-shallow " +
		"upload-pack verbose write-commit-graph write-fetch-head",
	// git ls-remote -h and --git-completion-helper-all (Apple Git 2.54.0), union the
	// options git-ls-remote(1) documents.
	"git ls-remote": "" +
		"branches exec exit-code get-url heads no-branches no-exec " +
		"no-exit-code no-get-url no-heads no-quiet no-refs no-server-option " +
		"no-sort no-symref no-tags no-upload-pack quiet refs server-option " +
		"sort symref tags upload-pack",
	// git pull -h and --git-completion-helper-all (Apple Git 2.54.0), union the
	// options git-pull(1) documents.
	"git pull": "" +
		"all allow-unrelated-histories append atomic autostash cleanup commit " +
		"compact-summary deepen depth dry-run edit exec ff ff-only filter " +
		"force gpg-sign ipv4 ipv6 jobs keep log mirror multiple " +
		"negotiate-only negotiation-tip no-all no-allow-unrelated-histories " +
		"no-append no-autostash no-cleanup no-commit no-compact-summary " +
		"no-deepen no-depth no-dry-run no-edit no-ff no-force no-gpg-sign " +
		"no-ipv4 no-ipv6 no-jobs no-keep no-log no-negotiation-tip " +
		"no-progress no-prune no-quiet no-rebase no-recurse-submodules " +
		"no-server-option no-set-upstream no-shallow-exclude no-shallow-since " +
		"no-show-forced-updates no-signoff no-squash no-stat no-strategy " +
		"no-strategy-option no-summary no-tags no-update-shallow " +
		"no-upload-pack no-verbose no-verify no-verify-signatures porcelain " +
		"prefetch progress prune prune-tags quiet rebase rebase-merges " +
		"recurse-submodules refmap server-option set-upstream shallow-exclude " +
		"shallow-since show-forced-updates signoff squash stat strategy " +
		"strategy-option summary tags unshallow update-shallow upload-pack " +
		"verbose verify verify-signatures",
	// git push -h and --git-completion-helper-all (Apple Git 2.54.0), union the
	// options git-push(1) documents.
	"git push": "" +
		"all atomic branches delete dry-run exec follow-tags force " +
		"force-if-includes force-with-lease ipv4 ipv6 mirror no-all no-atomic " +
		"no-branches no-delete no-dry-run no-exec no-follow-tags no-force " +
		"no-force-if-includes no-force-with-lease no-mirror no-porcelain " +
		"no-progress no-prune no-push-option no-quiet no-receive-pack " +
		"no-recurse-submodules no-repo no-set-upstream no-signed no-tags " +
		"no-thin no-verbose no-verify porcelain progress prune push-option " +
		"quiet receive-pack recurse-submodules repo set-upstream sign signed " +
		"tags thin verbose verify",
	// git reflog -h and --git-completion-helper-all (Apple Git 2.54.0), union the
	// options git-reflog(1) documents.
	"git reflog": "" +
		"all dry-run expire expire-unreachable no-all no-dry-run no-rewrite " +
		"no-single-worktree no-stale-fix no-updateref no-verbose rewrite " +
		"single-worktree stale-fix updateref verbose",
	// git reset -h and --git-completion-helper-all (Apple Git 2.54.0), union the
	// options git-reset(1) documents.
	"git reset": "" +
		"auto-advance hard intent-to-add inter-hunk-context keep " +
		"literal-pathspecs merge mixed no-auto-advance no-intent-to-add " +
		"no-patch no-pathspec-file-nul no-pathspec-from-file no-quiet " +
		"no-recurse-submodules no-refresh patch pathspec-file-nul " +
		"pathspec-from-file quiet recurse-submodules refresh soft unified",
	// git send-pack -h and --git-completion-helper-all (Apple Git 2.54.0), union the
	// options git-send-pack(1) documents.
	"git send-pack": "" +
		"all atomic dry-run exec force force-if-includes force-with-lease " +
		"helper-status mirror no-all no-atomic no-dry-run no-exec no-force " +
		"no-force-if-includes no-force-with-lease no-helper-status no-mirror " +
		"no-progress no-push-option no-quiet no-receive-pack no-remote " +
		"no-signed no-stateless-rpc no-stdin no-thin no-verbose progress " +
		"push-option quiet receive-pack remote sign signed stateless-rpc " +
		"stdin thin verbose",
}
