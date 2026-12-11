"""Patterns for inventory.py: how to detect each stack, and the entry points and sinks to list for it.

Each stack has:
- detect: (manifest file glob, substrings) pairs; the stack matches when a file with that name contains any of
  the substrings (an empty tuple matches any such file).
- extensions: the source files the entry and sink patterns run on.
- entry: (kind, regex, path regex or None). A named group 'label' names the entry point (route, topic, class).
- entry_files: (kind, path regex); a matching file is itself an entry point (Next.js API routes, pages).
- entry_if (optional): (kind, regex, text regex); like entry, but only in files whose whole text matches the text
  regex (exported functions of a Next.js 'use server' module).
- sinks: (kind, area, regex). 'area' is the rules/ category file that reviews the sink.

Keep the stack names equal to the rules/stacks/ file stems. Patterns favour recall: a false hit costs a short
review, a missed sink can hide a finding.
"""

JAVA_SPRING = {
    "detect": [("pom.xml", ("springframework",)), ("build.gradle", ("springframework",)),
               ("build.gradle.kts", ("springframework",))],
    "extensions": (".java", ".kt"),
    "entry": [
        ("route", r"@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b(?:\((?P<label>[^)]*)\))?", None),
        ("consumer", r"@(?:KafkaListener|RabbitListener|JmsListener|SqsListener|StreamListener)\b"
                     r"(?:\((?P<label>[^)]*)\))?", None),
        ("websocket", r"@(?:MessageMapping|SubscribeMapping)\b(?:\((?P<label>[^)]*)\))?", None),
        ("job", r"@Scheduled\b(?:\((?P<label>[^)]*)\))?", None),
        # Functional RouterFunction routes: route(GET("/x"), h), RouterFunctions.route().GET("/x", h), the Kotlin
        # router DSL. Not after '@', so Retrofit and Feign client annotations (@GET("/x")) stay out.
        ("route", r"(?<![@\w])(?:GET|POST|PUT|PATCH|DELETE)\s*\(\s*(?P<label>\"[^\"]*\")", None),
    ],
    "entry_files": [],
    "sinks": [
        ("sql", "injection-input",
         r"\b(?:createNativeQuery|createQuery|createSQLQuery)\s*\(|\bjdbcTemplate\.(?:query\w*|update|execute|"
         r"batchUpdate)\s*\(|\.(?:executeQuery|executeUpdate)\s*\("),
        ("command", "injection-input", r"Runtime\.getRuntime\(\)\.exec|\bnew ProcessBuilder\b"),
        ("deserialization", "injection-input",
         r"\bnew ObjectInputStream\b|\bXMLDecoder\b|\b(?:enable|activate)DefaultTyping\b|JsonTypeInfo\.Id\.CLASS"),
        ("xml-parser", "injection-input",
         r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SAXReader|SAXBuilder)\b"),
        ("expression", "injection-input", r"\bSpelExpressionParser\b|\bparseExpression\s*\("),
        ("file", "injection-input",
         r"\bnew File\s*\(|\bPaths\.get\s*\(|\bFiles\.(?:newInputStream|newOutputStream|readAllBytes|write|copy|"
         r"delete)\s*\(|\bMultipartFile\b"),
        ("outbound-http", "access-control",
         r"\bRestTemplate\b|\bWebClient\b|\bHttpURLConnection\b|\bnew URL\s*\(|\bOkHttpClient\b|@FeignClient\b"),
        ("redirect", "access-control", r"\"redirect:|\bsendRedirect\s*\(|\bRedirectView\b"),
        ("weak-crypto", "cryptography-data-protection",
         r"MessageDigest\.getInstance\(\s*\"(?:MD5|SHA-?1)\"|Cipher\.getInstance\(\s*\"[^\"]*(?:ECB|DES|RC4)|"
         r"\bnew Random\s*\("),
        ("tls", "cryptography-data-protection",
         r"\bX509TrustManager\b|\bNoopHostnameVerifier\b|\bsetHostnameVerifier\s*\(|ALLOW_ALL_HOSTNAME_VERIFIER"),
        ("token", "authentication-session", r"\bJwts\.parser|\bJWT\.(?:decode|require)\s*\(|\bJwtDecoder\b"),
    ],
}

NODE_BACKEND = {
    "detect": [("package.json", ('"express"', '"@nestjs/core"', '"fastify"', '"koa"', '"@hapi/hapi"', '"hono"',
                                 '"next"', '"nuxt"', '"@remix-run/', '"@sveltejs/kit"', '"astro"'))],
    "extensions": (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
    "entry": [
        # Any router variable name: router, cardsRouter, admin_routes.
        ("route", r"\b(?:app|server|api|fastify|\w*[Rr]outer|\w*[Rr]outes)\.(?:get|post|put|patch|delete|all|options|"
                  r"route)\s*\(\s*(?P<label>['\"`][^'\"`]*['\"`])", None),
        # Hapi and Fastify route objects: server.route({ method, path, handler }), also as an array. The label is
        # the path when it is on the same line.
        ("route", r"\b\w+\.route\s*\(\s*\[?\s*\{(?:[^}]*?\b(?:path|url)\s*:\s*(?P<label>['\"`][^'\"`]*['\"`]))?",
         None),
        ("route", r"@(?:Get|Post|Put|Patch|Delete|All|Options)\s*\((?P<label>[^)]*)\)", None),
        ("consumer", r"@(?:MessagePattern|EventPattern|Process|OnEvent|SubscribeMessage)\s*\((?P<label>[^)]*)\)",
         None),
        ("job", r"@(?:Cron|Interval|Timeout)\s*\((?P<label>[^)]*)\)", None),
        # Method decorators sit alone on their line; the REST @Query() parameter decorator is followed by a name.
        ("resolver", r"^\s*@(?:Resolver|Query|Mutation|Subscription|ResolveField)\s*\((?P<label>(?:[^()]|\(\))*)"
                     r"(?:\)\s*$|$)", None),
        ("route", r"^\s*export\s+(?:async\s+)?(?:function|const)\s+(?P<label>GET|POST|PUT|PATCH|DELETE)\b", None),
        # Next.js pages router data functions. getStaticProps also runs on the server when a page is revalidated.
        ("route", r"^\s*export\s+(?:async\s+)?(?:function|const)\s+(?P<label>getServerSideProps|getStaticProps)\b",
         None),
        ("route", r"\.(?P<label>getInitialProps)\s*=(?!=)", None),
        ("route", r"\bstatic\s+(?:async\s+)?(?P<label>getInitialProps)\s*\(", None),
        # Remix and React Router route modules: loader and action run on the server for every request.
        ("route", r"^\s*export\s+(?:async\s+)?(?:function|const|let)\s+(?P<label>loader|action)\b",
         r"(?:^|/)app/(?:routes/|root\.[jt]sx?$)"),
        # SvelteKit server load functions and form actions.
        ("route", r"^\s*export\s+(?:async\s+)?(?:function|const|let)\s+(?P<label>load|actions)\b",
         r"\+(?:page|layout)\.server\.[jt]s$"),
        ("server-action", r"^\s+['\"]use server['\"]", None),
    ],
    "entry_if": [
        ("server-action", r"^\s*export\s+(?:default\s+)?(?:async\s+function\s*\*?\s*|const\s+)(?P<label>\w+)",
         r"\A(?:\s|//[^\n]*|/\*[\s\S]*?\*/)*['\"]use server['\"]"),
    ],
    # Routers kept under any variable name: const users = new Router() (Koa), const v1 = new Hono(),
    # const admin = express.Router(). The first pattern finds the names in a file; the second, with {names}
    # replaced by them, lists routes on those routers.
    "router_objects": (r"\b(?:const|let|var)\s+(?P<name>\w+)\s*(?::[^=]*)?=\s*(?:new\s+)?(?:Router|KoaRouter|Hono|"
                       r"OpenAPIHono|express\.Router)\s*(?:<[^>]*>)?\s*\(",
                       r"\b(?:{names})\.(?:get|post|put|patch|delete|all|options|route)\s*\(\s*"
                       r"(?P<label>['\"`][^'\"`]*['\"`])"),
    "entry_files": [("route-file", r"(?:^|/)pages/api/"),
                    ("route-file", r"(?:^|/)server/(?:api|routes)/"),  # Nuxt and Nitro server routes
                    ("middleware", r"(?:^|/)(?:middleware|proxy)\.(?:js|mjs|ts)$")],
    "sinks": [
        ("command", "injection-input",
         r"(?<![\w.])(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(|\bchild_process\b"),
        ("code", "injection-input", r"(?<![\w.])eval\s*\(|\bnew Function\s*\(|\bvm\.(?:run\w*|Script)\b"),
        ("sql", "injection-input",
         r"\$(?:queryRawUnsafe|executeRawUnsafe)\b|\.raw\s*\(|\bsequelize\.query\s*\(|\.query\s*\(\s*`[^`]*\$\{|"
         r"\.query\s*\(\s*['\"][^'\"]*['\"]\s*\+"),
        ("nosql", "injection-input", r"\$where\b|\.find(?:One)?\s*\(\s*req\.(?:body|query|params)"),
        ("file", "injection-input",
         r"\bfs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream|unlink|rm)\b|"
         r"\bres\.(?:sendFile|download)\s*\(|\bmulter\b"),
        ("deserialization", "injection-input", r"\bunserialize\s*\(|node-serialize|\byaml\.load\s*\("),
        ("outbound-http", "access-control",
         r"\baxios(?:\.\w+)?\s*\(|\bgot(?:\.\w+)?\s*\(|\bhttps?\.(?:get|request)\s*\(|"
         r"(?<![\w.])fetch\s*\(\s*[^'\"`\s)]"),
        ("redirect", "access-control", r"\b(?:res|reply)\.redirect\s*\("),
        ("weak-crypto", "cryptography-data-protection",
         r"createHash\(\s*['\"](?:md5|sha1)['\"]|createCipher(?:iv)?\(\s*['\"][^'\"]*(?:ecb|des|rc4)|"
         r"\bMath\.random\s*\("),
        ("tls", "cryptography-data-protection", r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED"),
        ("token", "authentication-session", r"\bjwt\.(?:verify|decode|sign)\s*\(|\bjwtVerify\s*\("),
        ("cors", "configuration-supply-chain", r"(?<![\w.])cors\s*\(|Access-Control-Allow-Origin|\benableCors\s*\("),
    ],
}

PYTHON = {
    "detect": [(name, ("django", "fastapi", "flask", "starlette", "aiohttp", "litestar"))
               for name in ("pyproject.toml", "requirements*.txt", "Pipfile", "setup.py", "setup.cfg")],
    "extensions": (".py",),
    "entry": [
        ("route", r"@\w+\.(?:get|post|put|patch|delete|route|api_route|websocket)\s*\((?P<label>[^)]*)\)", None),
        ("route", r"\b(?:re_)?path\s*\(\s*(?P<label>r?['\"][^'\"]*['\"])", r"(?:^|/)urls\.py$"),
        ("view", r"^\s*class\s+(?P<label>\w+)\s*\([^)]*(?:ViewSet|APIView|View|Resource)\b", None),
        ("consumer", r"^\s*class\s+(?P<label>\w+)\s*\([^)]*WebsocketConsumer\b", None),
        ("job", r"@(?:shared_task|\w+\.task)\b", None),
    ],
    "entry_files": [],
    "sinks": [
        ("command", "injection-input", r"\bsubprocess\.\w+\s*\(|\bos\.(?:system|popen|exec\w*)\s*\("),
        ("code", "injection-input", r"(?<![\w.])(?:eval|exec)\s*\("),
        ("deserialization", "injection-input",
         r"\b(?:pickle|cPickle|dill|marshal|shelve)\.loads?\s*\(|\byaml\.(?:unsafe_)?load\s*\(|"
         r"\bjsonpickle\.decode\b"),
        ("sql", "injection-input",
         r"\.execute\s*\(\s*f['\"]|\.execute\s*\([^)]*%(?!\(\w+\)[a-zA-Z])\s*\(|\.execute\s*\([^)]*\.format\(|\.raw\s*\(|"
         r"\bRawSQL\s*\(|\.extra\s*\(|\btext\s*\(\s*f['\"]"),
        ("template", "injection-input",
         r"\brender_template_string\s*\(|\bmark_safe\s*\(|\bMarkup\s*\(|autoescape\s*=\s*False"),
        ("xml-parser", "injection-input", r"\b(?:etree|ElementTree|minidom|sax|lxml)\.\w*(?:parse|fromstring)\b"),
        ("file", "injection-input",
         r"\bsend_file\s*\(|\bsend_from_directory\s*\(|\bFileResponse\s*\(|\bopen\s*\([^)]*request\.|"
         r"\bos\.path\.join\s*\([^)]*request\."),
        ("outbound-http", "access-control",
         r"\brequests\.(?:get|post|put|patch|delete|head|request)\s*\(|\bhttpx\.(?:get|post|put|patch|delete|"
         r"request|AsyncClient|Client)\b|\burlopen\s*\(|\baiohttp\.ClientSession\b"),
        ("redirect", "access-control", r"(?<![\w.])redirect\s*\(|\bHttpResponseRedirect\s*\(|\bRedirectResponse\s*\("),
        ("weak-crypto", "cryptography-data-protection",
         r"\bhashlib\.(?:md5|sha1)\s*\(|\bMODE_ECB\b|(?<![\w.])random\.(?:random|randint|choice|randrange)\s*\("),
        ("tls", "cryptography-data-protection", r"verify\s*=\s*False|\bCERT_NONE\b|_create_unverified_context"),
        ("token", "authentication-session", r"\bjwt\.(?:decode|encode)\s*\("),
        ("config", "configuration-supply-chain",
         r"^\s*DEBUG\s*=\s*True|ALLOWED_HOSTS\s*=\s*\[\s*['\"]\*|CORS_(?:ALLOW_ALL_ORIGINS|ORIGIN_ALLOW_ALL)\s*=\s*True"),
    ],
}

GO = {
    "detect": [("go.mod", ())],
    "extensions": (".go",),
    "entry": [
        ("route", r"\.(?:GET|POST|PUT|PATCH|DELETE|Any|Handle|HandleFunc|Get|Post|Put|Patch|Delete|Group|Route)"
                  r"\s*\(\s*(?P<label>\"[^\"]*\")", None),
        ("grpc", r"\bRegister(?P<label>\w+)Server\s*\(", None),
        ("consumer", r"\.(?:Subscribe|QueueSubscribe|Consume)\s*\((?P<label>[^,)]*)", None),
    ],
    "entry_files": [],
    "sinks": [
        ("command", "injection-input", r"\bexec\.Command(?:Context)?\s*\("),
        ("sql", "injection-input",
         r"fmt\.Sprintf\(\s*\"\s*(?i:select|insert|update|delete|with)\b|"
         r"\.(?:Query|QueryRow|Exec|QueryContext|ExecContext|QueryRowContext|Raw|Where)\s*\([^)]*\+\s*\w"),
        ("template", "injection-input", r"\btemplate\.(?:HTML|JS|URL)\s*\(|\"text/template\""),
        ("file", "injection-input",
         r"\bos\.(?:Open|OpenFile|ReadFile|WriteFile|Create|Remove|RemoveAll)\s*\(|\bhttp\.ServeFile\s*\(|"
         r"\bfilepath\.Join\s*\("),
        ("deserialization", "injection-input", r"\bgob\.NewDecoder\b|\bxml\.(?:Unmarshal|NewDecoder)\b"),
        ("outbound-http", "access-control",
         r"\bhttp\.(?:Get|Post|PostForm|Head|NewRequest(?:WithContext)?)\s*\(|\bclient\.Do\s*\("),
        ("redirect", "access-control", r"\bhttp\.Redirect\s*\(|\.Redirect\s*\(\s*(?:http\.Status|30\d)"),
        ("weak-crypto", "cryptography-data-protection",
         r"\b(?:md5|sha1)\.(?:New|Sum)\b|\bdes\.NewCipher\b|\brc4\.|\"math/rand\""),
        ("tls", "cryptography-data-protection", r"InsecureSkipVerify\s*:\s*true"),
        ("token", "authentication-session", r"\bjwt\.(?:Parse|ParseWithClaims|ParseUnverified)\s*\("),
    ],
}

DOTNET = {
    "detect": [("*.csproj", ("Microsoft.AspNetCore", "Microsoft.NET.Sdk.Web"))],
    "extensions": (".cs", ".cshtml", ".razor"),
    "entry": [
        ("route", r"\[(?:Http(?:Get|Post|Put|Patch|Delete)|Route)\b(?:\s*\((?P<label>[^)]*)\))?", None),
        ("route", r"\.Map(?:Get|Post|Put|Patch|Delete|Methods|Group|Hub|Grpc\w*)\s*(?:<[^>]*>)?\s*\(\s*"
                  r"(?P<label>\"[^\"]*\")?", None),
        ("hub", r"class\s+(?P<label>\w+)\s*:\s*Hub\b", None),
        ("job", r"class\s+(?P<label>\w+)\s*:\s*(?:BackgroundService|IHostedService)\b", None),
        ("page", r"^\s*@page\b\s*(?P<label>\"[^\"]*\")?", None),
    ],
    "entry_files": [],
    "sinks": [
        ("sql", "injection-input",
         r"\b(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|SqlQueryRaw)\s*\(|\bnew SqlCommand\s*\(|"
         r"\.CommandText\s*="),
        ("command", "injection-input", r"\bProcess\.Start\s*\(|\bProcessStartInfo\b"),
        ("deserialization", "injection-input",
         r"\b(?:BinaryFormatter|LosFormatter|NetDataContractSerializer|SoapFormatter)\b|"
         r"TypeNameHandling\.(?:All|Auto|Objects|Arrays)"),
        ("xml-parser", "injection-input", r"\bXmlDocument\b|\bXmlTextReader\b|DtdProcessing\.Parse"),
        ("file", "injection-input",
         r"\bFile\.(?:ReadAll\w*|WriteAll\w*|Open\w*|Delete|Copy|Move)\s*\(|\bPath\.Combine\s*\(|\bIFormFile\b|"
         r"\bPhysicalFile\s*\("),
        ("raw-html", "client-side", r"\bHtml\.Raw\s*\(|\bMarkupString\b"),
        ("outbound-http", "access-control",
         r"\bnew HttpClient\s*\(|\bIHttpClientFactory\b|\bWebRequest\.Create\s*\(|"
         r"\.(?:GetAsync|PostAsync|SendAsync|GetStringAsync)\s*\("),
        ("redirect", "access-control", r"\b(?:Redirect|RedirectPermanent|LocalRedirect)\s*\("),
        ("weak-crypto", "cryptography-data-protection",
         r"\b(?:MD5|SHA1)\.Create\s*\(|\b(?:MD5|DES)CryptoServiceProvider\b|CipherMode\.ECB|\bnew Random\s*\("),
        ("tls", "cryptography-data-protection",
         r"ServerCertificate(?:Custom)?ValidationCallback|DangerousAcceptAnyServerCertificateValidator"),
        ("token", "authentication-session",
         r"Validate(?:Issuer|Audience|Lifetime)\s*=\s*false|RequireSignedTokens\s*=\s*false|\bReadJwtToken\s*\("),
    ],
}

PHP = {
    "detect": [("composer.json", ('"laravel/framework"', '"symfony/framework-bundle"', '"symfony/http-kernel"',
                                  '"slim/slim"', '"codeigniter4/framework"', '"cakephp/cakephp"',
                                  '"laminas/laminas-mvc"', '"livewire/livewire"')),
               ("wp-config.php", ()), ("wp-config-sample.php", ()),
               ("*.php", ("Plugin Name:",)), ("style.css", ("Theme Name:",))],
    "extensions": (".php", ".phtml", ".inc", ".twig", ".env", ".ini"),
    "entry": [
        ("route", r"\bRoute::(?:get|post|put|patch|delete|options|any|match|resource|apiResource|view|redirect)"
                  r"\s*\(\s*(?P<label>['\"][^'\"]*['\"])", None),
        ("route", r"#\[Route\s*\((?P<label>[^)\]]*)", None),
        ("route", r"@Route\s*\((?P<label>[^)]*)\)", None),
        ("route", r"\$(?:app|group|routes|router|r)->(?:get|post|put|patch|delete|any|map|match|add)"
                  r"\s*\(\s*(?P<label>['\"][^'\"]*['\"])", None),
        ("ajax", r"\badd_action\s*\(\s*(?P<label>['\"](?:wp_ajax_|admin_post_)[^'\"]*['\"])", None),
        ("rest-route", r"\bregister_rest_route\s*\((?P<label>[^)]*)", None),
        ("shortcode", r"\badd_shortcode\s*\(\s*(?P<label>['\"][^'\"]*['\"])", None),
        ("livewire", r"^\s*(?:final\s+)?class\s+(?P<label>\w+)\s+extends\s+(?:\\?Livewire\\)?Component\b",
         r"(?i)livewire"),
        ("job", r"\bimplements\s+(?:[\w\\]+,\s*)*ShouldQueue\b|#\[AsMessageHandler\b", None),
        ("request-input", r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|php://input", None),
    ],
    "entry_files": [("route-file", r"(?:^|/)routes/(?:web|api|channels)\.php$")],
    "sinks": [
        ("sql", "injection-input",
         r"\bDB::(?:raw|select|statement|unprepared)\s*\(|\b(?:where|orWhere|select|orderBy|having|groupBy)Raw\s*\(|"
         r"->orderBy\s*\(\s*\$request|\$wpdb->(?:query|get_results|get_var|get_row|get_col)\s*\(|"
         r"->(?:query|exec|prepare)\s*\(\s*(?:\"[^\"]*\$|['\"][^'\"]*['\"]\s*\.)|\bmysqli?_query\s*\(|"
         r"->(?:createQuery|executeQuery|executeStatement)\s*\("),
        ("command", "injection-input",
         r"(?<![\w>:$])(?:exec|shell_exec|system|passthru|proc_open|popen|pcntl_exec)\s*\(|=\s*`[^`]*\$|"
         r"\bProcess::fromShellCommandline\s*\("),
        ("code", "injection-input",
         r"(?<![\w>:$])(?:eval|assert|create_function)\s*\(|\bcall_user_func(?:_array)?\s*\(\s*\$|"
         r"\bnew\s+\$\w+|\bpreg_replace\s*\(\s*['\"](.)[^'\"]*\1[a-z]*e[a-z]*['\"]"),
        ("deserialization", "injection-input", r"(?<![\w>:])(?:maybe_)?unserialize\s*\(|phar://"),
        ("include", "injection-input", r"\b(?:include|require)(?:_once)?\b\s*\(?\s*[^;'\"\s(]*\$"),
        ("variable-overwrite", "injection-input", r"\bextract\s*\(\s*\$_|\bparse_str\s*\(\s*[^,)]*\)"),
        ("template", "injection-input",
         r"\{!!|\|\s*raw\b|autoescape\s*[=:(]?\s*false|->createTemplate\s*\(|\bBlade::render\s*\("),
        ("xml-parser", "injection-input",
         r"\bsimplexml_load_(?:string|file)\s*\(|->loadXML\s*\(|\bLIBXML_(?:NOENT|DTDLOAD)\b"),
        ("file", "injection-input",
         r"\b(?:file_get_contents|file_put_contents|fopen|readfile|unlink|move_uploaded_file)\s*\(|"
         r"->(?:storeAs|move)\s*\(|\bStorage::(?:get|put|download|delete)\s*\(|\bBinaryFileResponse\b|"
         r"response\(\)->(?:download|file)\s*\("),
        ("mass-assignment", "access-control",
         r"\$guarded\s*=\s*\[\s*\]|::unguard\s*\(|(?:->|::)(?:fill|create|update|forceFill|forceCreate)\s*\(\s*"
         r"\$request->(?:all|input|post)\s*\(\s*\)"),
        ("open-route", "access-control", r"['\"]permission_callback['\"]\s*=>\s*['\"]__return_true['\"]"),
        ("outbound-http", "access-control",
         r"\bcurl_init\s*\(|\bHttp::(?:get|post|put|patch|delete|send|withOptions)\s*\(|"
         r"\bnew\s+(?:\\?GuzzleHttp\\)?Client\s*\(|\bHttpClient::create\s*\(|\bwp_remote_(?:get|post|request)\s*\("),
        ("redirect", "access-control",
         r"\bredirect\s*\(\s*\$|redirect\(\)->(?:to|away)\s*\(|\bwp_redirect\s*\(|\bnew\s+RedirectResponse\s*\(|"
         r"\bheader\s*\(\s*['\"]Location:"),
        ("weak-crypto", "cryptography-data-protection",
         r"(?<![\w>:$])(?:md5|sha1|rand|mt_rand|uniqid|lcg_value|str_shuffle)\s*\(|['\"][\w-]*-ecb['\"]|\bmcrypt_"),
        ("tls", "cryptography-data-protection",
         r"CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*(?:=>|,)\s*(?:false|0)\b|['\"]verify['\"]\s*=>\s*false|"
         r"->withoutVerifying\s*\("),
        ("token", "authentication-session", r"\bJWT::(?:decode|encode)\s*\(|\bJWTAuth::\w+|\bnew\s+Parser\s*\("),
        ("config", "configuration-supply-chain",
         r"^\s*APP_DEBUG\s*=\s*(?:true|1)|^\s*APP_ENV\s*=\s*(?:local|dev)\b|^\s*display_errors\s*=\s*(?:On|1)|"
         r"\bphpinfo\s*\(|['\"]allowed_origins['\"]\s*=>\s*\[\s*['\"]\*"),
        ("debug-output", "logging-error-handling", r"(?<![\w>:$])(?:dd|dump|var_dump|print_r)\s*\("),
    ],
}

IAC_CI = {
    "detect": [("*.yml", ("runs-on:",)), ("*.yaml", ("runs-on:",)), (".gitlab-ci.yml", ()), ("Jenkinsfile", ()),
               ("azure-pipelines.yml", ()), ("bitbucket-pipelines.yml", ()),
               ("Dockerfile*", ()), ("*.Dockerfile", ()), ("Containerfile", ()),
               ("docker-compose*.y*ml", ()), ("compose.y*ml", ()), ("*.tf", ()), ("Chart.yaml", ()),
               ("*.y*ml", ("kind: Deployment", "kind: StatefulSet", "kind: DaemonSet", "kind: Pod", "kind: CronJob",
                           "kind: Ingress", "kind: Service"))],
    "extensions": (".yml", ".yaml", ".tf", ".tfvars", ".hcl", "Dockerfile", ".dockerfile", "Containerfile",
                   "Jenkinsfile"),
    "entry": [
        ("trigger", r"^\s*-?\s*(?P<label>pull_request_target|workflow_run|issue_comment|workflow_dispatch|"
                    r"repository_dispatch|workflow_call)\s*:?\s*$", r"(?:^|/)\.github/workflows/"),
        ("trigger", r"^['\"]?on['\"]?:\s*\[?[^#\n]*\b(?P<label>pull_request_target|workflow_run|issue_comment|"
                    r"workflow_dispatch|repository_dispatch|workflow_call)\b", r"(?:^|/)\.github/workflows/"),
        ("public-endpoint", r"^\s*kind:\s*(?P<label>Ingress|Gateway|HTTPRoute)\s*$", None),
        ("public-endpoint", r"^\s*type:\s*(?P<label>LoadBalancer|NodePort)\s*$", None),
        ("public-endpoint", r"^\s*resource\s+\"(?P<label>aws_lb|aws_alb|aws_api_gateway_rest_api|aws_apigatewayv2_api|"
                            r"aws_lambda_function_url|aws_cloudfront_distribution|google_cloud_run_\w+|"
                            r"azurerm_(?:application_gateway|api_management|linux_web_app|windows_web_app|"
                            r"\w*function_app))\"", r"\.tf$"),
    ],
    "entry_files": [("pipeline", r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$|(?:^|/)\.gitlab-ci\.yml$|"
                                 r"(?:^|/)Jenkinsfile$|(?:^|/)azure-pipelines\.ya?ml$|"
                                 r"(?:^|/)bitbucket-pipelines\.yml$|(?:^|/)\.circleci/config\.yml$")],
    "sinks": [
        ("script-injection", "configuration-supply-chain",
         r"\$\{\{\s*github\.(?:head_ref|event\.(?:issue|pull_request|comment|review|review_comment|discussion|"
         r"pages|commits|head_commit|workflow_run)\b)[^}]*\}\}|\bsh\s+[\"']{1,3}[^\"']*\$\{(?:params\.|"
         r"env\.(?:CHANGE_|BRANCH_NAME|GIT_BRANCH))"),
        ("untrusted-checkout", "configuration-supply-chain",
         r"\bref:\s*\$\{\{\s*github\.event\.(?:pull_request\.head\.(?:sha|ref)|workflow_run\.head_\w+)|"
         r"refs/pull/"),
        ("token-permissions", "configuration-supply-chain",
         r"\bpermissions:\s*write-all\b|^\s*(?:contents|packages|id-token|actions|pull-requests|deployments)"
         r"\s*:\s*write\s*$"),
        ("unpinned-action", "configuration-supply-chain",
         r"^\s*-?\s*uses:\s*['\"]?(?!\./)(?:docker://[^@\s'\"]+(?:\s|['\"]|$)|[\w.-]+/[\w./-]+@(?![0-9a-f]{40}\b))"),
        ("ci-secrets", "configuration-supply-chain",
         r"\bsecrets:\s*inherit\b|toJSON\(\s*secrets\s*\)|ACTIONS_ALLOW_UNSECURE_COMMANDS|"
         r"^\s*runs-on:.*\bself-hosted\b"),
        ("unpinned-image", "configuration-supply-chain",
         r"(?i:^\s*FROM\s+(?!scratch\b)(?:--platform=\S+\s+)?[^\s@]+?(?::latest)?(?:\s+AS\s+\S+)?\s*$)|"
         r"^\s*image:\s*['\"]?[^\s@'\"]+:latest['\"]?\s*$"),
        ("container-root", "configuration-supply-chain",
         r"(?i:^\s*USER\s+(?:root|0)\b)|\bprivileged:\s*true\b|\ballowPrivilegeEscalation:\s*true\b|"
         r"\bhost(?:Network|PID|IPC):\s*true\b|^\s*-?\s*hostPath:|\brunAsUser:\s*0\b|\b(?:SYS|NET)_ADMIN\b|"
         r"/var/run/docker\.sock|\bnetwork_mode:\s*['\"]?host\b"),
        ("remote-code", "configuration-supply-chain",
         r"(?i:^\s*ADD\s+https?://)|\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"),
        ("plain-secret", "cryptography-data-protection",
         r"^\s*kind:\s*Secret\s*$|(?i:^\s*(?:ENV|ARG)\s+\w*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY)\w*)|"
         r"^\s*\w*(?:password|secret|token|access_key|private_key)\w*\s*=\s*\"[^\"$]{6,}\""),
        ("rbac", "access-control",
         r"\bcluster-admin\b|^\s*(?:-\s*)?(?:verbs|resources|apiGroups):\s*\[\s*['\"]\*['\"]|"
         r"^\s*-\s*['\"]\*['\"]\s*$"),
        ("public-storage", "access-control",
         r"\bacl\s*=\s*\"public-read(?:-write)?\"|\b(?:block_public_acls|block_public_policy|ignore_public_acls|"
         r"restrict_public_buckets)\s*=\s*false|\bpublicly_accessible\s*=\s*true|"
         r"\b(?:public_network_access_enabled|allow_nested_items_to_be_public|allow_blob_public_access)\s*=\s*true|"
         r"\"allUsers\"|\"allAuthenticatedUsers\""),
        ("open-ingress", "configuration-supply-chain",
         r"\"0\.0\.0\.0/0\"|\"::/0\"|\bsource_address_prefix\s*=\s*\"(?:\*|Internet)\""),
        ("wildcard-iam", "access-control",
         r"[\"']?Action[\"']?\s*[:=]\s*\[?\s*[\"'](?:[\w-]+:)?\*[\"']|\bactions\s*=\s*\[\s*\"(?:[\w-]+:)?\*\"|"
         r"[\"']?Principal[\"']?\s*[:=]\s*[\"']\*[\"']|\biam:PassRole\b"),
        ("unencrypted", "cryptography-data-protection",
         r"\b(?:storage_)?encrypted\s*=\s*false|\b(?:enable_https_traffic_only|https_only)\s*=\s*false|"
         r"\bmin(?:imum)?_tls_version\s*=\s*\"(?:TLS1_[01]|1\.[01])\""),
        ("audit-logging", "logging-error-handling",
         r"\b(?:enable_logging|enable_log_file_validation|is_multi_region_trail)\s*=\s*false"),
        ("no-auth", "access-control", r"\bauthori[sz]ation(?:_type)?\s*=\s*\"NONE\""),
    ],
}

WEB_FRONTEND = {
    "detect": [("package.json", ('"react"', '"@angular/core"', '"vue"', '"svelte"', '"solid-js"', '"next"',
                                 '"nuxt"', '"astro"'))],
    "extensions": (".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".astro"),
    "entry": [
        ("route", r"\bpath\s*:\s*(?P<label>['\"`][^'\"`]*['\"`])", r"(?i)rout"),
        ("route", r"<Route\b[^>]*\bpath\s*=\s*\{?(?P<label>['\"`][^'\"`]*['\"`])", None),
        ("message-listener", r"addEventListener\s*\(\s*['\"]message['\"]|\bonmessage\s*=", None),
        ("url-input", r"\blocation\.(?:hash|search)\b|\bnew URLSearchParams\s*\(|\buseSearchParams\s*\(|"
                      r"\$route\.query|\bActivatedRoute\b", None),
    ],
    "entry_files": [("page-file", r"(?:^|/)(?:pages|app|routes)/.*\.(?:jsx|tsx|vue|svelte|astro)$")],
    "sinks": [
        ("dom-html", "client-side",
         r"\bdangerouslySetInnerHTML\b|\.(?:innerHTML|outerHTML)\s*\+?=|\binsertAdjacentHTML\s*\(|"
         r"\bdocument\.write(?:ln)?\s*\(|\bv-html\b|\{@html\b|\bbypassSecurityTrust\w+\s*\(|\[innerHTML\]"),
        ("code", "client-side",
         r"(?<![\w.])eval\s*\(|\bnew Function\s*\(|\bset(?:Timeout|Interval)\s*\(\s*['\"`]"),
        ("navigation", "client-side",
         r"\blocation(?:\.href)?\s*=(?!=)|\blocation\.(?:assign|replace)\s*\(|\bwindow\.open\s*\("),
        ("post-message", "client-side", r"\.postMessage\s*\("),
        ("token-storage", "client-side", r"\b(?:localStorage|sessionStorage)\.setItem\s*\("),
        ("public-secret", "client-side",
         r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|EXPO_PUBLIC)_(?!\w*(?:ANON|PUBLISHABLE)_KEY\b)"
         r"\w*(?:SECRET|KEY|TOKEN|PASSWORD)\b"),
    ],
}

MOBILE = {
    "detect": [("package.json", ('"react-native"', '"expo"')), ("pubspec.yaml", ()),
               ("AndroidManifest.xml", ()), ("Podfile", ())],
    "extensions": (".kt", ".java", ".swift", ".m", ".dart", ".js", ".jsx", ".ts", ".tsx", ".xml", ".plist"),
    "entry": [
        ("exported-component", r"android:exported\s*=\s*\"true\"", None),
        ("deep-link", r"<data\s[^>]*android:scheme\s*=\s*(?P<label>\"[^\"]*\")", None),
        ("deep-link", r"<key>CFBundleURLSchemes</key>|applinks:(?P<label>[\w.-]+)", None),
        ("deep-link", r"\bLinking\.(?:addEventListener|getInitialURL)\b|\buseURL\s*\(|\bonOpenURL\b|"
                      r"\bgetInitialLink\s*\(|\buriLinkStream\b|\bonNewIntent\s*\(", None),
        ("screen", r"<\w+\.Screen\b[^>]*\bname\s*=\s*(?P<label>['\"][^'\"]*['\"])", None),
    ],
    "entry_files": [],
    "sinks": [
        ("webview", "client-side",
         r"\baddJavascriptInterface\s*\(|\bsetJavaScriptEnabled\s*\(\s*true|\bsetAllowFileAccess\w*\s*\(\s*true|"
         r"\bWKWebView\b|\bevaluateJavascript\s*\(|\binjectedJavaScript\b|<WebView\b|\bWebViewController\b"),
        ("storage", "client-side",
         r"\bSharedPreferences\b|\bAsyncStorage\.setItem\s*\(|\b(?:NS)?UserDefaults\b|\bMMKV\b"),
        ("intent", "client-side",
         r"\bget\w*Extra\s*\(|\bPendingIntent\.get\w*\s*\(|\bsendBroadcast\s*\("),
        ("network", "cryptography-data-protection",
         r"NSAllowsArbitraryLoads|usesCleartextTraffic\s*=\s*\"true\"|cleartextTrafficPermitted\s*=\s*\"true\"|"
         r"\bonReceivedSslError\b|\bX509TrustManager\b|\bbadCertificateCallback\b"),
        ("logging", "logging-error-handling", r"\bLog\.[dvi]\s*\(|\bNSLog\s*\(|\bdebugPrint\s*\("),
    ],
}

BAAS = {
    "detect": [("package.json", ('"@supabase/supabase-js"', '"@supabase/ssr"', '"firebase"', '"firebase-admin"',
                                 '"firebase-functions"')),
               ("config.toml", ("supabase",)),
               ("*.sql", ("auth.uid()", "auth.jwt()", "row level security", "ROW LEVEL SECURITY")),
               ("firebase.json", ()), ("firestore.rules", ()), ("storage.rules", ()), ("database.rules.json", ()),
               ("pubspec.yaml", ("supabase_flutter", "cloud_firestore", "firebase_"))],
    "extensions": (".sql", ".rules", ".json", ".toml", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".dart"),
    "entry": [
        ("table", r"(?i)^\s*create\s+table\s+(?:if\s+not\s+exists\s+)?(?P<label>[\w.\"]+)", r"\.sql$"),
        ("view", r"(?i)^\s*create\s+(?:or\s+replace\s+)?(?:materialized\s+)?view\s+(?:if\s+not\s+exists\s+)?"
                 r"(?P<label>[\w.\"]+)", r"\.sql$"),
        ("rpc", r"(?i)^\s*create\s+(?:or\s+replace\s+)?function\s+(?P<label>[\w.\"]+)", r"\.sql$"),
        ("storage-bucket", r"(?i)\binsert\s+into\s+storage\.buckets\b", r"\.sql$"),
        ("rules-match", r"^\s*match\s+(?P<label>/[^\s{]+)", r"\.rules$"),
        ("cloud-function", r"^\s*(?:export\s+const\s+|exports\.)(?P<label>\w+)\s*=\s*(?:functions\.|"
                           r"on(?:Call|Request|Document\w+|Object\w+|Schedule|Value\w+|Message\w+|TaskDispatched)\b|"
                           r"before\w+\s*\()", None),
    ],
    "entry_files": [("edge-function", r"(?:^|/)supabase/functions/[^/_][^/]*/index\.(?:ts|js)$")],
    "sinks": [
        ("rls-disabled", "access-control", r"(?i)\bdisable\s+row\s+level\s+security\b|\bbypassrls\b"),
        ("policy", "access-control", r"(?i)^\s*(?:create|alter)\s+policy\b"),
        ("security-definer", "access-control", r"(?i)\bsecurity\s+definer\b"),
        ("grant", "access-control", r"(?i)\bgrant\b.*\bto\s+(?:anon|authenticated|public)\b"),
        ("user-metadata", "access-control", r"\buser_metadata\b|\braw_user_meta_data\b"),
        ("service-key", "access-control",
         r"(?i)\bservice_role\b|SERVICE_ROLE_KEY|SUPABASE_SERVICE_KEY|\bsb_secret_|\bfirebase-admin\b|"
         r"\badmin\.initializeApp\s*\(|"
         r"\"private_key\"\s*:"),
        ("open-rule", "access-control",
         r"\bif\s+true\b|\bif\s+request\.auth\s*!=\s*null\s*;|request\.time\s*<\s*timestamp\.date|"
         r"\"\.(?:read|write)\"\s*:\s*(?:true|\"true\"|\"auth\s*!=\s*null\")"),
        ("storage-bucket", "access-control", r"\.(?:createBucket|updateBucket)\s*\("),
        ("unverified-session", "authentication-session", r"\.auth\.getSession\s*\(|\bverify_jwt\s*=\s*false\b"),
    ],
}

STACKS = {
    "java-spring": JAVA_SPRING,
    "node-backend": NODE_BACKEND,
    "python": PYTHON,
    "go": GO,
    "dotnet": DOTNET,
    "php": PHP,
    "iac-ci": IAC_CI,
    "web-frontend": WEB_FRONTEND,
    "mobile": MOBILE,
    "baas": BAAS,
}

# Paths never scanned: dependencies, build output and generated code. Supabase migrations are kept: they hold the
# RLS policies that are the API's access control.
SKIP_PATH = (r"(?:^|/)(?:node_modules|vendor|dist|build|out|target|bin|obj|\.next|\.nuxt|\.svelte-kit|coverage|"
             r"Pods|\.gradle|\.git|\.terraform|venv|\.venv|site-packages|__pycache__)/|"
             r"(?:^|/)(?:storage/framework|bootstrap/cache|var/cache)/|(?:^|/)(?<!supabase/)migrations/|"
             r"\.min\.js$|\.d\.ts$")

# Test code is reviewed only through the tests check in rules/00-overview.md, not as attack surface.
TEST_PATH = (r"(?:^|/)(?:tests?|__tests__|__mocks__|specs?|testdata|fixtures|mocks?|e2e|cypress)/|"
             r"(?:^|/)src/test/|[._-](?:test|spec)\.\w+$|_test\.go$|(?:^|/)test_[^/]*\.py$|Tests?\.(?:cs|java|kt|php)$")

# Lines skipped before matching: imports name an API without using it. Narrow enough that SQL lines starting with
# "using (" or "from" and C# using declarations ("using var x = ...") still count as code.
IMPORT_LINE = (r"^\s*(?:import\s|package\s|#include\b|@import\b|from\s+\S+\s+import\b|"
               r"(?:global\s+)?using\s+(?:static\s+)?[\w.]+\s*(?:=\s*[\w.<>]+\s*)?;|"
               r"use\s+(?:function\s+|const\s+)?\\?[\w\\]+(?:\s+as\s+\w+)?\s*;)")
