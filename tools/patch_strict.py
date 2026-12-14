import io

p = r"crates\stetho-core\src\probes\text_sweep.rs"
s = io.open(p, encoding="utf-8").read()

old = """        let token = &run[s..i];
        // token 可以以数字开头（例如 %00xaflag{...}）：只要其中至少有 2 个字母就算
        if token.len() < 2 || token.iter().filter(|c| c.is_ascii_alphabetic()).count() < 2 {
            i += 1;
            continue;
        }"""
new = """        let token = &run[s..i];
        // token 可以以数字开头（例如 %00xaflag{...}）：只要其中至少有 2 个字母就算；
        // 但长度限制在 2..=20 —— flag 前缀不会长到几十个字符。
        if token.len() < 2
            || token.len() > 20
            || token.iter().filter(|c| c.is_ascii_alphabetic()).count() < 2
        {
            i += 1;
            continue;
        }"""
assert old in s
s = s.replace(old, new)

old2 = """            // 内容要像一段载荷，而不是空串/纯标点
            let alnum = content.iter().filter(|c| c.is_ascii_alphanumeric()).count();
            if alnum >= 3 {"""
new2 = """            // 内容要像一段载荷，而不是空串/纯标点：
            //   4..=128 个字符、字母数字占比 >= 一半、且不含花括号外的奇怪符号
            //  （随机像素数据里凑出来的 "Ax~B~|@" 这种要挡掉）
            let alnum = content.iter().filter(|c| c.is_ascii_alphanumeric()).count();
            let allowed_extra = b"_-@!? .,:;#$%^&*+=/".contains;
            let clean = content.iter().all(|c| {
                c.is_ascii_alphanumeric() || (allowed_extra(c) && *c != b'*' && *c != b'&')
                    || *c == b'*' || *c == b'&'
            });
            if (4..=128).contains(&content.len()) && alnum * 2 >= content.len() && clean {"""
assert old2 in s
s = s.replace(old2, new2)

old_t = """    #[test]
    fn code_keywords_not_flag() {"""
new_t = """    #[test]
    fn random_braces_are_not_flag() {
        let d = b"p8m{Ax~B~|@} qojsqkvrlwokvplwqmxsozrq{sr|sr|ts}";
        let f = scan(d);
        assert!(!f.iter().any(|x| x.id == "text.flag_literal"));
    }

    #[test]
    fn code_keywords_not_flag() {"""
assert old_t in s
s = s.replace(old_t, new_t)
io.open(p, "w", encoding="utf-8").write(s)
print("ok")
