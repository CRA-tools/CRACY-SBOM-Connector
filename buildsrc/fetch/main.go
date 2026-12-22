// otdots-fetch: the SBOM connector's git client. The connector runs in the
// edge's sandbox, where no git program can be counted on, so this small
// program (go-git, built with cgo so names resolve through glibc over TCP,
// CC-40) reads a repository's head and makes a shallow copy of it.
//
//	otdots-fetch head  <url>              prints the head commit
//	otdots-fetch clone <url> <dir> [commit]
//	                                      a depth-1 copy of the head (and of
//	                                      its submodules, best effort), the
//	                                      .git folders removed; prints JSON
//	                                      {commit, partial, submodules}.
//	                                      With commit, refuses a head that
//	                                      has moved on.
//	otdots-fetch tags  <url>              prints JSON {commit: [tag, ...]}, the
//	                                      peeled commit of an annotated tag
//	                                      winning (no token: public only)
//
// The token, if any, is read from OTDOTS_FETCH_TOKEN and sent only to the
// repository's own host (never to a submodule elsewhere). Only https.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/transport"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/go-git/go-git/v5/storage/memory"
)

type submodule struct {
	Path    string `json:"path"`
	URL     string `json:"url"`
	Commit  string `json:"commit"`
	Fetched bool   `json:"fetched"`
}

type result struct {
	Commit     string      `json:"commit"`
	Partial    bool        `json:"partial"`
	Submodules []submodule `json:"submodules"`
}

const maxSubmodules = 1000

func main() {
	if len(os.Args) < 3 {
		fail(errors.New("usage: otdots-fetch head <url> | clone <url> <dir> [commit]"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	u := os.Args[2]
	if err := checkURL(u); err != nil {
		fail(err)
	}
	switch os.Args[1] {
	case "head":
		c, err := head(ctx, u)
		if err != nil {
			fail(err)
		}
		fmt.Println(c)
	case "clone":
		if len(os.Args) < 4 {
			fail(errors.New("clone needs a folder"))
		}
		want := ""
		if len(os.Args) > 4 {
			want = os.Args[4]
		}
		r, err := clone(ctx, u, os.Args[3], want)
		if err != nil {
			fail(err)
		}
		_ = json.NewEncoder(os.Stdout).Encode(r)
	case "tags":
		t, err := tags(ctx, u)
		if err != nil {
			fail(err)
		}
		_ = json.NewEncoder(os.Stdout).Encode(t)
	default:
		fail(fmt.Errorf("unknown command %q", os.Args[1]))
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "otdots-fetch:", err)
	os.Exit(1)
}

func checkURL(u string) error {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "https" || p.Host == "" || p.User != nil {
		return errors.New("only an https address without a user name is fetched")
	}
	return nil
}

func host(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return ""
	}
	return strings.ToLower(p.Host)
}

// auth is the token for u, only when u is on the repository's host.
func auth(repoURL, u string) transport.AuthMethod {
	tok := os.Getenv("OTDOTS_FETCH_TOKEN")
	if tok == "" || host(repoURL) != host(u) {
		return nil
	}
	return &githttp.BasicAuth{Username: "x-access-token", Password: tok}
}

// tags lists the repository's tags by the commit they point at. Asked
// without a token: a submodule elsewhere is a public repository, or nothing.
func tags(ctx context.Context, u string) (map[string][]string, error) {
	rem := git.NewRemote(memory.NewStorage(), &config.RemoteConfig{Name: "origin", URLs: []string{u}})
	refs, err := rem.ListContext(ctx, &git.ListOptions{PeelingOption: git.AppendPeeled})
	if err != nil {
		return nil, err
	}
	at, peeled := map[string]string{}, map[string]bool{}
	for _, r := range refs {
		name := r.Name().String()
		if !strings.HasPrefix(name, "refs/tags/") || r.Type() != plumbing.HashReference {
			continue
		}
		name = strings.TrimPrefix(name, "refs/tags/")
		isPeeled := strings.HasSuffix(name, "^{}")
		name = strings.TrimSuffix(name, "^{}")
		if name == "" || len(name) > 128 || strings.ContainsAny(name, " \t\r\x00") {
			continue
		}
		if isPeeled || !peeled[name] {
			at[name] = r.Hash().String()
		}
		if isPeeled {
			peeled[name] = true
		}
	}
	out := map[string][]string{}
	for name, sha := range at {
		out[sha] = append(out[sha], name)
	}
	return out, nil
}

func head(ctx context.Context, u string) (string, error) {
	rem := git.NewRemote(memory.NewStorage(), &config.RemoteConfig{Name: "origin", URLs: []string{u}})
	refs, err := rem.ListContext(ctx, &git.ListOptions{Auth: auth(u, u)})
	if err != nil {
		return "", err
	}
	byName := map[plumbing.ReferenceName]*plumbing.Reference{}
	for _, r := range refs {
		byName[r.Name()] = r
	}
	r := byName[plumbing.HEAD]
	for i := 0; r != nil && r.Type() == plumbing.SymbolicReference && i < 5; i++ {
		r = byName[r.Target()]
	}
	if r == nil || r.Hash().IsZero() {
		return "", errors.New("the repository has no head commit")
	}
	return r.Hash().String(), nil
}

func clone(ctx context.Context, u, dir, want string) (result, error) {
	repo, err := git.PlainCloneContext(ctx, dir, false, &git.CloneOptions{
		URL: u, Auth: auth(u, u), Depth: 1, SingleBranch: true, Tags: git.NoTags,
	})
	if err != nil {
		return result{}, err
	}
	ref, err := repo.Head()
	if err != nil {
		return result{}, err
	}
	res := result{Commit: ref.Hash().String(), Submodules: []submodule{}}
	if want != "" && res.Commit != want {
		_ = os.RemoveAll(dir)
		return result{}, errors.New("the repository has moved on since the scan")
	}
	if _, err := os.Stat(filepath.Join(dir, ".gitmodules")); err == nil {
		res.Partial = !submodules(ctx, u, repo, &res, 0)
	}
	removeGit(dir)
	return res, nil
}

// submodules fetches each submodule at the commit the tree names, depth 1;
// false when any could not be fetched.
func submodules(ctx context.Context, repoURL string, repo *git.Repository, res *result, depth int) bool {
	wt, err := repo.Worktree()
	if err != nil {
		return false
	}
	subs, err := wt.Submodules()
	if err != nil {
		return false
	}
	ok := true
	for _, s := range subs {
		if len(res.Submodules) >= maxSubmodules {
			return false
		}
		cfg := s.Config()
		st, _ := s.Status()
		entry := submodule{Path: cfg.Path, URL: cfg.URL}
		if st != nil {
			entry.Commit = st.Expected.String()
		}
		if checkURL(cfg.URL) == nil && depth < 8 {
			err := s.UpdateContext(ctx, &git.SubmoduleUpdateOptions{Init: true, Depth: 1, Auth: auth(repoURL, cfg.URL)})
			if err == nil {
				entry.Fetched = true
				if sr, err := s.Repository(); err == nil {
					if _, err := os.Stat(filepath.Join(wtRoot(sr), ".gitmodules")); err == nil {
						if !submodules(ctx, repoURL, sr, res, depth+1) {
							ok = false
						}
					}
				}
			}
		}
		if !entry.Fetched {
			ok = false
		}
		res.Submodules = append(res.Submodules, entry)
	}
	return ok
}

func wtRoot(r *git.Repository) string {
	wt, err := r.Worktree()
	if err != nil {
		return ""
	}
	return wt.Filesystem.Root()
}

func removeGit(dir string) {
	var gits []string
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Name() == ".git" {
			gits = append(gits, p)
			if info.IsDir() {
				return filepath.SkipDir
			}
		}
		return nil
	})
	for _, g := range gits {
		_ = os.RemoveAll(g)
	}
}
