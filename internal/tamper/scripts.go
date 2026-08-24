package tamper

import (
	"encoding/base64"
	"fmt"
	"math/rand"
	"regexp"
	"strings"
)

// nolint:funlen // one registration per tamper reads better as a single block.
func init() {
	// ---- whitespace substitution -------------------------------------------
	register("space2comment", "", "space -> /**/",
		func(s string) string { return replaceSpaces(s, func() string { return "/**/" }) })

	register("space2plus", "", "space -> +",
		func(s string) string { return replaceSpaces(s, func() string { return "+" }) })

	register("space2randomblank", "", "space -> random whitespace char (%09 %0A %0C %0D %0B)",
		func(s string) string {
			return replaceSpaces(s, func() string { return pick("%09", "%0A", "%0C", "%0D", "%0B") })
		})

	register("space2hash", "MySQL", "space -> %23<rand>%0A (MySQL inline comment)",
		func(s string) string {
			return replaceSpaces(s, func() string { return "%23" + randStr(rand.Intn(4)+3) + "%0A" })
		})

	register("space2mysqldash", "MySQL", "space -> --<rand>%0A",
		func(s string) string {
			return replaceSpaces(s, func() string { return "--" + randStr(rand.Intn(4)+3) + "%0A" })
		})

	register("space2dash", "MSSQL/SQLite", "space -> --<rand>%0A (generic dash comment)",
		func(s string) string {
			return replaceSpaces(s, func() string { return "--" + randStr(rand.Intn(4)+3) + "%0A" })
		})

	register("space2mssqlblank", "MSSQL", "space -> random control char accepted by MSSQL",
		func(s string) string {
			return replaceSpaces(s, func() string {
				return pick("%01", "%02", "%03", "%04", "%05", "%06", "%07", "%08",
					"%09", "%0B", "%0C", "%0D", "%0E", "%0F", "%1A")
			})
		})

	register("space2mssqlhash", "MSSQL", "space -> %23%0A",
		func(s string) string { return replaceSpaces(s, func() string { return "%23%0A" }) })

	register("multiplespaces", "", "pad keywords with 2-5 spaces",
		func(s string) string {
			return applyToKeywords(s, func(kw string) string {
				return strings.Repeat(" ", rand.Intn(4)+1) + kw
			})
		})

	// ---- case / comment obfuscation ----------------------------------------
	register("randomcase", "", "randomise keyword letter case",
		func(s string) string {
			return quoteAware(s, func(_ int, b byte) string {
				if b >= 'a' && b <= 'z' && rand.Intn(2) == 0 {
					return string(b - 32)
				}
				if b >= 'A' && b <= 'Z' && rand.Intn(2) == 0 {
					return string(b + 32)
				}
				return ""
			})
		})

	register("uppercase", "", "force keywords uppercase",
		func(s string) string {
			return applyToKeywords(s, strings.ToUpper)
		})

	register("lowercase", "", "force keywords lowercase",
		func(s string) string {
			return applyToKeywords(s, strings.ToLower)
		})

	register("randomcomments", "MySQL", "split keywords with /**/ (SE/**/LECT)",
		func(s string) string {
			return applyToKeywords(s, func(kw string) string {
				if len(kw) < 4 {
					return kw
				}
				cut := rand.Intn(len(kw)-2) + 1
				return kw[:cut] + "/**/" + kw[cut:]
			})
		})

	register("nonrecursivereplacement", "", "SELECT -> SELSELECTECT (defeats single-pass strip filters)",
		func(s string) string {
			return applyToKeywords(s, func(kw string) string {
				if len(kw) < 4 {
					return kw
				}
				mid := len(kw) / 2
				return kw[:mid] + kw + kw[mid:]
			})
		})

	register("versionedkeywords", "MySQL", "wrap keywords in /*!KEYWORD*/",
		func(s string) string {
			return applyToKeywordCalls(s, func(kw string, isCall bool) (string, bool) {
				if isCall {
					return "/*!" + kw + "(*/", true
				}
				return "/*!" + kw + "*/", false
			})
		})

	register("versionedmorekeywords", "MySQL", "wrap keywords in /*!50000KEYWORD*/",
		func(s string) string {
			return applyToKeywordCalls(s, func(kw string, isCall bool) (string, bool) {
				if isCall {
					return "/*!50000" + kw + "(*/", true
				}
				return "/*!50000" + kw + "*/", false
			})
		})

	register("halfversionedmorekeywords", "MySQL", "prefix keywords with unbalanced /*!00000",
		func(s string) string {
			return applyToKeywords(s, func(kw string) string { return "/*!00000" + kw })
		})

	register("modsecurityversioned", "MySQL", "wrap whole payload in /*!00000...*/",
		func(s string) string {
			if s == "" {
				return s
			}
			return "/*!00000" + s + "*/"
		})

	register("modsecurityzeroversioned", "MySQL", "wrap whole payload in /*!00000*/ with leading comment",
		func(s string) string {
			if s == "" {
				return s
			}
			return "/*!00000*/" + s
		})

	register("informationschemacomment", "MySQL", "append /**/ after information_schema",
		func(s string) string {
			re := regexp.MustCompile(`(?i)(information_schema)`)
			return re.ReplaceAllString(s, "${1}/**/")
		})

	// ---- character encoding -------------------------------------------------
	register("charencode", "", "URL-encode every character",
		func(s string) string {
			var sb strings.Builder
			for i := 0; i < len(s); i++ {
				if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
					sb.WriteString(s[i : i+3])
					i += 2
					continue
				}
				fmt.Fprintf(&sb, "%%%02x", s[i])
			}
			return sb.String()
		})

	register("chardoubleencode", "", "double URL-encode every character",
		func(s string) string {
			var sb strings.Builder
			for i := 0; i < len(s); i++ {
				fmt.Fprintf(&sb, "%%25%02x", s[i])
			}
			return sb.String()
		})

	register("charunicodeencode", "ASP/ASP.NET", "%u00XX unicode-encode every character",
		func(s string) string {
			var sb strings.Builder
			for i := 0; i < len(s); i++ {
				if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
					sb.WriteString(s[i : i+3])
					i += 2
					continue
				}
				fmt.Fprintf(&sb, "%%u00%02x", s[i])
			}
			return sb.String()
		})

	register("overlongutf8", "", "overlong UTF-8 encode every character",
		func(s string) string {
			var sb strings.Builder
			for i := 0; i < len(s); i++ {
				c := s[i]
				if c >= 0x80 {
					sb.WriteByte(c)
					continue
				}
				fmt.Fprintf(&sb, "%%%02x%%%02x", 0xC0|(c>>6), 0x80|(c&0x3F))
			}
			return sb.String()
		})

	register("htmlencode", "", "HTML-entity encode non-alphanumeric chars",
		func(s string) string {
			var sb strings.Builder
			for i := 0; i < len(s); i++ {
				if isWordByte(s[i]) || s[i] == ' ' {
					sb.WriteByte(s[i])
					continue
				}
				fmt.Fprintf(&sb, "&#%d;", s[i])
			}
			return sb.String()
		})

	register("hexentities", "", "hex HTML-entity encode every character",
		func(s string) string {
			var sb strings.Builder
			for i := 0; i < len(s); i++ {
				fmt.Fprintf(&sb, "&#x%x;", s[i])
			}
			return sb.String()
		})

	register("base64encode", "", "base64-encode the whole payload",
		func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) })

	register("percentage", "ASP", "prefix each character with %% (IIS/ASP quirk)",
		func(s string) string {
			return quoteAware(s, func(_ int, b byte) string {
				if isWordByte(b) {
					return "%" + string(b)
				}
				return ""
			})
		})

	// ---- quote handling -----------------------------------------------------
	register("apostrophemask", "", "' -> UTF-8 fullwidth apostrophe",
		func(s string) string { return strings.ReplaceAll(s, "'", "%EF%BC%87") })

	register("apostrophenullencode", "", "' -> %00%27",
		func(s string) string { return strings.ReplaceAll(s, "'", "%00%27") })

	register("escapequotes", "", "' -> \\' and \" -> \\\"",
		func(s string) string {
			s = strings.ReplaceAll(s, `'`, `\'`)
			return strings.ReplaceAll(s, `"`, `\"`)
		})

	register("unmagicquotes", "MySQL", "' -> %bf%27 with trailing comment (GBK multibyte)",
		func(s string) string {
			if !strings.Contains(s, "'") {
				return s
			}
			return strings.ReplaceAll(s, "'", "%bf%27") + "-- "
		})

	register("appendnullbyte", "MS Access", "append %00 to the payload",
		func(s string) string { return s + "%00" })

	register("sp_password", "MSSQL", "append sp_password to blank the query in MSSQL logs",
		func(s string) string { return s + "sp_password" })

	// ---- operator rewriting -------------------------------------------------
	register("equaltolike", "", "= -> LIKE",
		func(s string) string {
			return regexp.MustCompile(`\s*=\s*`).ReplaceAllString(s, " LIKE ")
		})

	register("equaltorlike", "MySQL/MSSQL", "= -> RLIKE",
		func(s string) string {
			return regexp.MustCompile(`\s*=\s*`).ReplaceAllString(s, " RLIKE ")
		})

	register("greatest", "", "A > B -> GREATEST(A, B+1) = A",
		func(s string) string {
			re := regexp.MustCompile(`(\w+|\)|'[^']*')\s*>\s*(\d+)`)
			return re.ReplaceAllStringFunc(s, func(m string) string {
				sub := re.FindStringSubmatch(m)
				return fmt.Sprintf("GREATEST(%s,%s+1)=%s", sub[1], sub[2], sub[1])
			})
		})

	register("between", "", "A > B -> A NOT BETWEEN 0 AND B",
		func(s string) string {
			re := regexp.MustCompile(`\s*>\s*(\d+)`)
			return re.ReplaceAllString(s, " NOT BETWEEN 0 AND ${1}")
		})

	register("symboliclogical", "", "AND -> && , OR -> ||",
		func(s string) string {
			s = regexp.MustCompile(`(?i)\bAND\b`).ReplaceAllString(s, "%26%26")
			return regexp.MustCompile(`(?i)\bOR\b`).ReplaceAllString(s, "%7C%7C")
		})

	register("unionalltounion", "", "UNION ALL SELECT -> UNION SELECT",
		func(s string) string {
			return regexp.MustCompile(`(?i)UNION\s+ALL\s+SELECT`).ReplaceAllString(s, "UNION SELECT")
		})

	// ---- function rewriting -------------------------------------------------
	register("ifnull2ifisnull", "MySQL/SQLite", "IFNULL(A,B) -> IF(ISNULL(A),B,A)",
		func(s string) string {
			re := regexp.MustCompile(`(?i)IFNULL\(([^,]+?),\s*([^)]+?)\)`)
			return re.ReplaceAllString(s, "IF(ISNULL(${1}),${2},${1})")
		})

	register("ifnull2casewhenisnull", "MySQL", "IFNULL(A,B) -> CASE WHEN ISNULL(A) THEN (B) ELSE (A) END",
		func(s string) string {
			re := regexp.MustCompile(`(?i)IFNULL\(([^,]+?),\s*([^)]+?)\)`)
			return re.ReplaceAllString(s, "CASE WHEN ISNULL(${1}) THEN (${2}) ELSE (${1}) END")
		})

	register("concat2concatws", "MySQL", "CONCAT(A,B) -> CONCAT_WS(MID(CHAR(0),0,0),A,B)",
		func(s string) string {
			re := regexp.MustCompile(`(?i)CONCAT\(`)
			return re.ReplaceAllString(s, "CONCAT_WS(MID(CHAR(0),0,0),")
		})

	register("commalessmid", "MySQL", "MID(A,B,C) -> MID(A FROM B FOR C)",
		func(s string) string {
			re := regexp.MustCompile(`(?i)MID\(([^,]+),\s*(\d+),\s*(\d+)\)`)
			return re.ReplaceAllString(s, "MID(${1} FROM ${2} FOR ${3})")
		})

	register("commalesslimit", "MySQL", "LIMIT M, N -> LIMIT N OFFSET M",
		func(s string) string {
			re := regexp.MustCompile(`(?i)LIMIT\s+(\d+)\s*,\s*(\d+)`)
			return re.ReplaceAllString(s, "LIMIT ${2} OFFSET ${1}")
		})

	register("substring2leftright", "", "SUBSTRING(A,B,1) -> RIGHT(LEFT(A,B),1)",
		func(s string) string {
			re := regexp.MustCompile(`(?i)SUBSTRING\(([^,]+),\s*(\d+),\s*1\)`)
			return re.ReplaceAllString(s, "RIGHT(LEFT(${1},${2}),1)")
		})

	register("bluecoat", "MySQL", "space after keyword -> %09, = -> LIKE (Blue Coat proxy)",
		func(s string) string {
			re := regexp.MustCompile(`(?i)(\b(?:UNION|SELECT|FROM|WHERE|AND|OR|ORDER|GROUP|LIMIT)\b)\s+`)
			s = re.ReplaceAllString(s, "${1}%09")
			return regexp.MustCompile(`\s*=\s*`).ReplaceAllString(s, " LIKE ")
		})
}
