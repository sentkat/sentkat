// sentkat upload: CI 에서 라이브러리 목록을 만들어 Sentkat 서버로 보낸다.
//
//	sentkat upload --server https://sentkat.example --token "$SENTKAT_TOKEN"
//
// 환경 변수로도 줄 수 있다: SENTKAT_SERVER, SENTKAT_TOKEN, SENTKAT_EXCLUDE(쉼표로 구분한 사내 패키지 접두어).
// 업로드가 실패해도 종료 코드는 0 이다(빌드를 멈추지 않음). --strict 를 주면 실패 시 1.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/sentkat/sentkat/internal/uploader"
)

var version = "dev"

func main() {
	if len(os.Args) < 2 || os.Args[1] != "upload" {
		if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version") {
			fmt.Println("sentkat-uploader", version)
			return
		}
		fmt.Fprintln(os.Stderr, "사용법: sentkat upload --server <주소> --token <토큰> [--dir .] [--sbom 파일] [--exclude 접두어,…] [--dry-run] [--strict]")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("upload", flag.ExitOnError)
	server := fs.String("server", os.Getenv("SENTKAT_SERVER"), "Sentkat 서버 주소")
	tok := fs.String("token", os.Getenv("SENTKAT_TOKEN"), "업로드 토큰(SENTKAT_TOKEN)")
	dir := fs.String("dir", ".", "훑을 디렉터리")
	sbom := fs.String("sbom", "", "이미 만든 SBOM JSON(Syft·CycloneDX·SPDX). 주면 Syft 를 돌리지 않는다")
	syft := fs.String("syft", "syft", "syft 실행 파일")
	exclude := fs.String("exclude", os.Getenv("SENTKAT_EXCLUDE"), "보내지 않을 사내 패키지 이름 접두어(쉼표 구분)")
	dry := fs.Bool("dry-run", false, "보내지 않고 보낼 내용만 출력")
	strict := fs.Bool("strict", false, "업로드 실패 시 종료 코드 1")
	fs.Parse(os.Args[2:])

	code := run(*server, *tok, *dir, *sbom, *syft, *exclude, *dry)
	if code != 0 && !*strict {
		code = 0
	}
	os.Exit(code)
}

func run(server, tok, dir, sbom, syft, exclude string, dry bool) int {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	var purls []string
	var err error
	if sbom != "" {
		f, ferr := os.Open(sbom)
		if ferr != nil {
			return fail("SBOM 파일을 열 수 없음: %v", ferr)
		}
		purls, err = uploader.PURLsFromJSON(f)
		f.Close()
	} else {
		purls, err = uploader.RunSyft(ctx, syft, dir)
	}
	if err != nil {
		return fail("%v", err)
	}
	var prefixes []string
	if exclude != "" {
		prefixes = strings.Split(exclude, ",")
	}
	pkgs, sum := uploader.Reduce(purls, prefixes)
	line := summary(sum)

	body, err := uploader.Body(pkgs, "sentkat-uploader/"+version, uploader.Source())
	if err != nil {
		return fail("%v", err)
	}
	if dry {
		fmt.Println("sentkat: --dry-run, 보내지 않음. " + strings.Replace(line, "전송", "보낼 예정", 1))
		var pretty map[string]any
		json.Unmarshal(body, &pretty)
		out, _ := json.MarshalIndent(pretty, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	if server == "" || tok == "" {
		return fail("--server 와 --token(또는 SENTKAT_SERVER, SENTKAT_TOKEN)이 필요합니다")
	}
	res, err := uploader.Send(ctx, server, tok, body)
	if err != nil {
		return fail("서버에 보내지 못함: %v", err)
	}
	switch {
	case res.Status == 202 && res.Skipped:
		fmt.Printf("sentkat: %s. 직전과 같은 목록이라 대조는 건너뜀. %s\n", line, res.ProjectURL)
		return 0
	case res.Status == 202:
		fmt.Printf("sentkat: %s. %s\n", line, res.ProjectURL)
		return 0
	case res.Status == 401:
		reason := map[string]string{"token_expired": "토큰이 만료됨", "token_revoked": "토큰이 폐기됨", "token_invalid": "토큰을 찾을 수 없음"}[res.Error]
		return fail("업로드 거절(%s). %s. 새 토큰 발급: %s", reason, res.Message, res.ManageURL)
	default:
		return fail("업로드 거절(HTTP %d %s). %s %s", res.Status, res.Error, res.Message, res.Field)
	}
}

func summary(s uploader.Summary) string {
	var parts []string
	ecos := make([]string, 0, len(s.ByEco))
	for e := range s.ByEco {
		ecos = append(ecos, e)
	}
	sort.Strings(ecos)
	for _, e := range ecos {
		parts = append(parts, fmt.Sprintf("%s %d", e, s.ByEco[e]))
	}
	out := fmt.Sprintf("패키지 %d개 전송", s.Sent)
	if len(parts) > 0 {
		out += "(" + strings.Join(parts, ", ") + ")"
	}
	if s.Excluded > 0 {
		out += fmt.Sprintf(", 사내 패키지 %d개 제외", s.Excluded)
	}
	if s.Unsupported > 0 {
		out += fmt.Sprintf(", 버전을 알 수 없거나 지원하지 않는 것 %d개 건너뜀", s.Unsupported)
	}
	return out
}

func fail(format string, args ...any) int {
	fmt.Fprintf(os.Stderr, "sentkat: "+format+" (빌드는 계속됩니다)\n", args...)
	return 1
}
