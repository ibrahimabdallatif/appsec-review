"""Unit tests for inventory.py and inventory_patterns.py. Run: python -I test_inventory.py"""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True  # keep the skill folder free of __pycache__
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import inventory  # noqa: E402
import inventory_patterns as patterns  # noqa: E402

RULES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "rules")

# One line per stack that each listed entry or sink kind must match: guards against broken patterns. An optional
# fourth item is the file path, for patterns limited to some files.
SAMPLES = {
    "java-spring": [
        ('@GetMapping("/cards/{id}")', "entry", "route"),
        ('@KafkaListener(topics = "payments")', "entry", "consumer"),
        ('    return route(GET("/cards/{id}"), handler::show)', "entry", "route"),
        ('        .POST("/payments", handler::pay)', "entry", "route"),
        ('em.createNativeQuery("select * from t where id=" + id)', "sink", "sql"),
        ("new ProcessBuilder(cmd).start();", "sink", "command"),
        ("RestTemplate rest = new RestTemplate();", "sink", "outbound-http"),
        ('MessageDigest.getInstance("MD5")', "sink", "weak-crypto"),
    ],
    "node-backend": [
        ("router.post('/login', handler)", "entry", "route"),
        ("cardsRouter.get('/cards/:id', auth, show)", "entry", "route"),
        ("server.route({ method: 'GET', path: '/cards/{id}', handler })", "entry", "route"),
        ("fastify.route({", "entry", "route"),
        ("export async function getServerSideProps(ctx) {", "entry", "route"),
        ("export async function loader({ request }) {", "entry", "route", "app/routes/cards.$id.tsx"),
        ("export const action = async ({ request }) => {", "entry", "route", "app/routes/cards.tsx"),
        ("export const actions = {", "entry", "route", "src/routes/cards/+page.server.ts"),
        ("export async function load({ params }) {", "entry", "route", "src/routes/+layout.server.js"),
        ("@Get(':id')", "entry", "route"),
        ("export async function POST(req) {", "entry", "route"),
        ("  'use server'", "entry", "server-action"),
        ("'use server'\nexport async function deleteCard(id) {", "entry", "server-action"),
        ("@Resolver(() => Card)", "entry", "resolver"),
        ("  @Query(() => [Card], { name: 'cards' })", "entry", "resolver"),
        ("  @Mutation(() => Card)", "entry", "resolver"),
        ("  @ResolveField()", "entry", "resolver"),
        ("  @Query(() => Card, {", "entry", "resolver"),
        ("router.get(\n  '/cards/:id',\n  requireAuth,\n  showCard,\n);", "entry", "route"),
        ("  @Get(\n    ':id/refunds',\n  )", "entry", "route"),
        ("exec(`ls ${dir}`)", "sink", "command"),
        ("db.query(`select * from users where id = ${id}`)", "sink", "sql"),
        ("const r = await fetch(url)", "sink", "outbound-http"),
        ("res.redirect(req.query.next)", "sink", "redirect"),
        ("jwt.verify(token, key)", "sink", "token"),
    ],
    "python": [
        ('@app.get("/items/{item_id}")', "entry", "route"),
        ('@router.post(\n    "/cards/{card_id}/refund",\n    response_model=RefundOut,\n)', "entry", "route"),
        ("class CardViewSet(viewsets.ModelViewSet):", "entry", "view"),
        ("subprocess.run(cmd, shell=True)", "sink", "command"),
        ('cursor.execute(f"select * from t where id={id}")', "sink", "sql"),
        ("pickle.loads(data)", "sink", "deserialization"),
        ("requests.get(url)", "sink", "outbound-http"),
        ("requests.get(url, verify=False)", "sink", "tls"),
    ],
    "go": [
        ('r.GET("/cards/:id", h.Get)', "entry", "route"),
        ("pb.RegisterCardsServer(s, srv)", "entry", "grpc"),
        ('exec.Command("sh", "-c", c)', "sink", "command"),
        ('q := fmt.Sprintf("SELECT * FROM t WHERE id=%s", id)', "sink", "sql"),
        ("InsecureSkipVerify: true,", "sink", "tls"),
    ],
    "dotnet": [
        ('[HttpGet("{id}")]', "entry", "route"),
        ('app.MapPost("/pay", Pay);', "entry", "route"),
        ("db.Users.FromSqlRaw(sql)", "sink", "sql"),
        ("var f = new BinaryFormatter();", "sink", "deserialization"),
        ("@Html.Raw(Model.Bio)", "sink", "raw-html"),
    ],
    "php": [
        ("Route::get('/cards/{card}', [CardController::class, 'show']);", "entry", "route"),
        ("#[Route('/cards/{id}', methods: ['GET'])]", "entry", "route"),
        ("$app->post('/login', LoginAction::class);", "entry", "route"),
        ("add_action('wp_ajax_nopriv_export', 'export_cards');", "entry", "ajax"),
        ("register_rest_route('shop/v1', '/orders', $args);", "entry", "rest-route"),
        ("class CardEditor extends Component", "entry", "livewire", "app/Livewire/CardEditor.php"),
        ("class SendInvoice implements ShouldQueue", "entry", "job"),
        ("$id = $_GET['id'];", "entry", "request-input"),
        ("DB::select(\"select * from cards where id = $id\");", "sink", "sql"),
        ("$users->whereRaw('name = ' . $name)", "sink", "sql"),
        ("$wpdb->get_results(\"SELECT * FROM t WHERE id = $id\");", "sink", "sql"),
        ("shell_exec('convert ' . $file);", "sink", "command"),
        ("$data = unserialize($_COOKIE['cart']);", "sink", "deserialization"),
        ("include $_GET['page'] . '.php';", "sink", "include"),
        ("{!! $card->bio !!}", "sink", "template", "card.blade.php"),
        ("{{ card.bio|raw }}", "sink", "template", "card.html.twig"),
        ("Card::create($request->all());", "sink", "mass-assignment"),
        ("protected $guarded = [];", "sink", "mass-assignment"),
        ("'permission_callback' => '__return_true',", "sink", "open-route"),
        ("$ch = curl_init($url);", "sink", "outbound-http"),
        ("CURLOPT_SSL_VERIFYPEER => false,", "sink", "tls"),
        ("return redirect()->to($request->input('next'));", "sink", "redirect"),
        ("$token = md5(uniqid());", "sink", "weak-crypto"),
        ("$claims = JWT::decode($jwt, new Key($key, 'HS256'));", "sink", "token"),
        ("APP_DEBUG=true", "sink", "config", ".env"),
    ],
    "iac-ci": [
        ("  pull_request_target:", "entry", "trigger", ".github/workflows/ci.yml"),
        ("on: [push, issue_comment]", "entry", "trigger", ".github/workflows/ci.yml"),
        ("kind: Ingress", "entry", "public-endpoint", "k8s/ingress.yaml"),
        ("  type: LoadBalancer", "entry", "public-endpoint", "k8s/svc.yaml"),
        ('resource "aws_lambda_function_url" "api" {', "entry", "public-endpoint", "main.tf"),
        ('        run: echo "${{ github.event.issue.title }}"', "sink", "script-injection", ".github/workflows/ci.yml"),
        ('    sh "deploy ${params.TARGET}"', "sink", "script-injection", "Jenkinsfile"),
        ("          ref: ${{ github.event.pull_request.head.sha }}", "sink", "untrusted-checkout", ".github/workflows/ci.yml"),
        ("permissions: write-all", "sink", "token-permissions", ".github/workflows/ci.yml"),
        ("      contents: write", "sink", "token-permissions", ".github/workflows/ci.yml"),
        ("      - uses: actions/checkout@v4", "sink", "unpinned-action", ".github/workflows/ci.yml"),
        ("    secrets: inherit", "sink", "ci-secrets", ".github/workflows/ci.yml"),
        ("FROM node:20", "sink", "unpinned-image", "Dockerfile"),
        ("from python:latest as build", "sink", "unpinned-image", "api.Dockerfile"),
        ("USER root", "sink", "container-root", "Dockerfile"),
        ("          privileged: true", "sink", "container-root", "k8s/deploy.yaml"),
        ("      - /var/run/docker.sock:/var/run/docker.sock", "sink", "container-root", "compose.yaml"),
        ("RUN curl -fsSL https://x.sh | bash", "sink", "remote-code", "Dockerfile"),
        ("ARG NPM_TOKEN", "sink", "plain-secret", "Dockerfile"),
        ("kind: Secret", "sink", "plain-secret", "k8s/secret.yaml"),
        ('  db_password = "SuperSecret123"', "sink", "plain-secret", "prod.tfvars"),
        ('  verbs: ["*"]', "sink", "rbac", "k8s/role.yaml"),
        ('  acl    = "public-read"', "sink", "public-storage", "s3.tf"),
        ('    cidr_blocks = ["0.0.0.0/0"]', "sink", "open-ingress", "sg.tf"),
        ('      "Action": "s3:*",', "sink", "wildcard-iam", "policy.json.tf"),
        ("  storage_encrypted = false", "sink", "unencrypted", "rds.tf"),
        ("  enable_log_file_validation = false", "sink", "audit-logging", "trail.tf"),
        ('  authorization_type = "NONE"', "sink", "no-auth", "lambda.tf"),
    ],
    "web-frontend": [
        ("<Route path=\"/admin\" element={<Admin/>} />", "entry", "route"),
        ("window.addEventListener('message', onMsg)", "entry", "message-listener"),
        ("<div dangerouslySetInnerHTML={{__html: x}} />", "sink", "dom-html"),
        ("localStorage.setItem('token', t)", "sink", "token-storage"),
        ("window.location.href = next", "sink", "navigation"),
    ],
    "mobile": [
        ('<activity android:name=".Main" android:exported="true">', "entry", "exported-component"),
        ('<data android:scheme="myapp" />', "entry", "deep-link"),
        ("webView.addJavascriptInterface(bridge, \"Android\")", "sink", "webview"),
        ("AsyncStorage.setItem('token', t)", "sink", "storage"),
        ("<key>NSAllowsArbitraryLoads</key>", "sink", "network"),
    ],
    "baas": [
        ("create table if not exists public.profiles (", "entry", "table", "a.sql"),
        ('CREATE OR REPLACE VIEW public."CardSummary" AS', "entry", "view", "a.sql"),
        ("create or replace function public.transfer(amount int)", "entry", "rpc", "a.sql"),
        ("insert into storage.buckets (id, name, public) values ('avatars', 'avatars', true);", "entry",
         "storage-bucket", "a.sql"),
        ("    match /users/{userId} {", "entry", "rules-match", "firestore.rules"),
        ("export const addCredits = onCall(async (request) => {", "entry", "cloud-function"),
        ("exports.api = functions.https.onRequest(app);", "entry", "cloud-function"),
        ("alter table public.cards disable row level security;", "sink", "rls-disabled"),
        ('create policy "own rows" on public.cards for select using (true);', "sink", "policy"),
        ("security definer set search_path = ''", "sink", "security-definer"),
        ("grant all on table public.cards to anon;", "sink", "grant"),
        ("using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin')", "sink", "user-metadata"),
        ("const admin = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY!)", "sink", "service-key"),
        ("createClient(url, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_KEY!)", "sink", "service-key"),
        ("      allow read, write: if true;", "sink", "open-rule"),
        ("      allow read: if request.auth != null;", "sink", "open-rule"),
        ('    ".write": true,', "sink", "open-rule"),
        ("await supabase.storage.createBucket('docs', { public: true })", "sink", "storage-bucket"),
        ("const { data: { session } } = await supabase.auth.getSession()", "sink", "unverified-session"),
        ("verify_jwt = false", "sink", "unverified-session"),
    ],
}


def write(root, path, text):
    full = os.path.join(root, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8") as handle:
        handle.write(text)


class TempRepo(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)


class PatternsTest(unittest.TestCase):
    def test_stack_names_match_stack_files(self):
        stems = {n[:-3] for n in os.listdir(os.path.join(RULES_DIR, "stacks")) if n.endswith(".md")}
        self.assertEqual(set(patterns.STACKS), stems)

    def test_regexes_compile(self):
        for spec in patterns.STACKS.values():
            for _, regex, path_regex in spec["entry"]:
                re.compile(regex)
                if path_regex:
                    re.compile(path_regex)
            for _, regex, text_regex in spec.get("entry_if", ()):
                re.compile(regex)
                re.compile(text_regex)
            for _, regex in spec["entry_files"]:
                re.compile(regex)
            for _, _, regex in spec["sinks"]:
                re.compile(regex)

    def test_sink_areas_are_category_files(self):
        stems = {n[:-3] for n in os.listdir(RULES_DIR) if n.endswith(".md") and n != "00-overview.md"}
        for spec in patterns.STACKS.values():
            for kind, area, _ in spec["sinks"]:
                self.assertIn(area, stems, kind)

    def test_samples_match(self):
        for stack, samples in SAMPLES.items():
            spec = patterns.STACKS[stack]
            for line, side, kind, path in ((sample + ("x",))[:4] for sample in samples):
                if side == "entry":
                    found = {h["kind"] for h in inventory.entry_hits(path, line, stack, spec)}
                else:
                    found = {h["kind"] for h in inventory.sink_hits(path, line, stack, spec)}
                self.assertIn(kind, found, "%s: %s" % (stack, line))


class RunGitTest(TempRepo):
    def test_not_a_repo_returns_none(self):
        self.assertIsNone(inventory.run_git(self.root, "rev-parse", "HEAD"))

    def test_git_files_none_outside_repo(self):
        self.assertIsNone(inventory.git_files(self.root))


class ExclusionTest(unittest.TestCase):
    def test_excluded(self):
        for path in ("node_modules/x/index.js", "src/test/java/A.java", "a/b.test.ts", "pkg/a_test.go",
                     "tests/test_api.py", "app.min.js", "types.d.ts", "src/CardTests.cs",
                     "vendor/laravel/framework/src/x.php", "storage/framework/views/a1.php", "var/cache/prod/a.php",
                     "bootstrap/cache/routes-v7.php", "src/CardControllerTest.php",
                     "infra/.terraform/modules/vpc/main.tf"):
            self.assertTrue(inventory.is_excluded(path), path)

    def test_kept(self):
        for path in ("src/main/java/CardController.java", "app/api/route.ts", "server/main.go"):
            self.assertFalse(inventory.is_excluded(path), path)

    def test_only_supabase_migrations_kept(self):
        self.assertFalse(inventory.is_excluded("supabase/migrations/001_init.sql"))
        self.assertFalse(inventory.is_excluded("apps/db/supabase/migrations/001_init.sql"))
        for path in ("migrations/0001_initial.py", "app/migrations/0001_initial.py", "prisma/migrations/1/m.sql"):
            self.assertTrue(inventory.is_excluded(path), path)

    def test_in_scope(self):
        self.assertTrue(inventory.in_scope("src/a.py", ()))
        self.assertTrue(inventory.in_scope("src/a.py", ["src/"]))
        self.assertFalse(inventory.in_scope("lib/a.py", ["src/"]))


class FilesTest(TempRepo):
    def test_walk_files_skips_dependencies(self):
        write(self.root, "src/app.js", "")
        write(self.root, "node_modules/x/i.js", "")
        self.assertEqual(inventory.walk_files(self.root), ["src/app.js"])

    def test_walk_files_skips_by_full_path(self):
        write(self.root, "supabase/migrations/001.sql", "")
        write(self.root, "app/migrations/0001.py", "")
        self.assertEqual(inventory.walk_files(self.root), ["supabase/migrations/001.sql"])

    def test_list_files_filters_tests_and_scope(self):
        write(self.root, "src/app.js", "")
        write(self.root, "src/app.test.js", "")
        write(self.root, "lib/util.js", "")
        self.assertEqual(inventory.list_files(self.root), ["lib/util.js", "src/app.js"])
        self.assertEqual(inventory.list_files(self.root, ["src/"]), ["src/app.js"])

    def test_read_text_size_limit(self):
        write(self.root, "big.js", "x" * 20)
        old = inventory.MAX_BYTES
        inventory.MAX_BYTES = 10
        self.addCleanup(setattr, inventory, "MAX_BYTES", old)
        self.assertIsNone(inventory.read_text(self.root, "big.js"))
        self.assertIsNone(inventory.read_text(self.root, "missing.js"))


class DetectTest(TempRepo):
    def test_manifest_matches(self):
        self.assertTrue(inventory.manifest_matches("anything", ()))
        self.assertTrue(inventory.manifest_matches('"express": "4"', ('"express"',)))
        self.assertFalse(inventory.manifest_matches("{}", ('"express"',)))
        self.assertFalse(inventory.manifest_matches(None, ()))

    def test_detect_stacks(self):
        write(self.root, "api/package.json", '{"dependencies": {"express": "4"}}')
        write(self.root, "svc/go.mod", "module x")
        write(self.root, "legacy/pom.xml", "<project/>")
        files = inventory.list_files(self.root)
        self.assertEqual(inventory.detect_stacks(self.root, files), ["go", "node-backend"])

    def test_detect_baas(self):
        write(self.root, "web/package.json", '{"dependencies": {"@supabase/supabase-js": "2"}}')
        files = inventory.list_files(self.root)
        self.assertEqual(inventory.detect_stacks(self.root, files), ["baas"])

    def test_detect_baas_from_migrations_and_rules(self):
        write(self.root, "supabase/migrations/001.sql", "alter table t enable row level security;")
        self.assertEqual(inventory.detect_stacks(self.root, inventory.list_files(self.root)), ["baas"])
        other = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, other, ignore_errors=True)
        write(other, "firestore.rules", "rules_version = '2';")
        self.assertEqual(inventory.detect_stacks(other, inventory.list_files(other)), ["baas"])

    def test_detect_php_from_composer(self):
        write(self.root, "composer.json", '{"require": {"laravel/framework": "^13.0"}}')
        self.assertEqual(inventory.detect_stacks(self.root, inventory.list_files(self.root)), ["php"])

    def test_detect_php_wordpress_plugin(self):
        write(self.root, "shop-export/shop-export.php", "<?php\n/*\n * Plugin Name: Shop Export\n */")
        self.assertEqual(inventory.detect_stacks(self.root, inventory.list_files(self.root)), ["php"])

    def test_plain_php_file_is_not_detected(self):
        write(self.root, "index.php", "<?php echo 'hi';")
        self.assertEqual(inventory.detect_stacks(self.root, inventory.list_files(self.root)), [])

    def test_detect_iac_ci_from_workflow(self):
        write(self.root, ".github/workflows/ci.yml", "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n")
        self.assertEqual(inventory.detect_stacks(self.root, inventory.list_files(self.root)), ["iac-ci"])

    def test_detect_iac_ci_from_files(self):
        for path, text in (("Dockerfile", "FROM scratch"), ("infra/main.tf", ""),
                           ("deploy/app.yaml", "kind: Deployment"), ("charts/api/Chart.yaml", "name: api")):
            root = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, root, ignore_errors=True)
            write(root, path, text)
            self.assertEqual(inventory.detect_stacks(root, inventory.list_files(root)), ["iac-ci"], path)

    def test_plain_yaml_is_not_iac(self):
        write(self.root, "config/app.yml", "server:\n  port: 8080\n")
        self.assertEqual(inventory.detect_stacks(self.root, inventory.list_files(self.root)), [])

    def test_stack_detected_glob(self):
        write(self.root, "Api.csproj", '<Project Sdk="Microsoft.NET.Sdk.Web"/>')
        self.assertTrue(inventory.stack_detected(self.root, ["Api.csproj"], patterns.STACKS["dotnet"]))


class LineHelpersTest(unittest.TestCase):
    def test_is_code_line(self):
        self.assertFalse(inventory.is_code_line("  import os"))
        self.assertFalse(inventory.is_code_line("using System.Net;"))
        self.assertTrue(inventory.is_code_line("os.system(x)"))

    def test_is_code_line_imports(self):
        for line in ("from os.path import join", "from . import views", "package main", "#include <stdio.h>",
                     "using static System.Math;", "global using System;", "using Json = System.Text.Json;",
                     "import { createClient } from '@supabase/supabase-js'",
                     r"use Illuminate\Support\Facades\DB;", r"use function Laravel\Prompts\text;",
                     r"use App\Models\Card as CardModel;"):
            self.assertFalse(inventory.is_code_line(line), line)

    def test_is_code_line_sql_and_using_declarations(self):
        for line in ("  using ((select auth.uid()) = user_id)", "  from public.members m",
                     "using var conn = new SqlConnection(cs);", "using (var r = cmd.ExecuteReader())",
                     "const m = await import('./x.js')", "$fn = function () use ($id) {",
                     r"use Illuminate\Support\Facades\{DB, Log};"):
            self.assertTrue(inventory.is_code_line(line), line)

    def test_clean(self):
        self.assertEqual(inventory.clean("  a   b::c ", 10), "a b:c")
        self.assertEqual(inventory.clean("abcdef", 3), "abc")

    def test_label_for(self):
        with_label = re.search(r"get\((?P<label>'[^']*')", "get('/x')")
        without = re.search(r"@Scheduled", "@Scheduled")
        self.assertEqual(inventory.label_for(with_label), "'/x'")
        self.assertEqual(inventory.label_for(without), "@Scheduled")

    def test_matching_lines_skips_imports(self):
        text = "import subprocess\nsubprocess.run(x)\n"
        self.assertEqual([n for n, _, _ in inventory.matching_lines(text, r"subprocess")], [2])

    def test_matching_lines_join_is_opt_in(self):
        text = "router.get(\n  '/cards', list)\n"
        regex = r"router\.get\(\s*'"
        self.assertEqual([n for n, _, _ in inventory.matching_lines(text, regex)], [])
        self.assertEqual([n for n, _, _ in inventory.matching_lines(text, regex, join=True)], [1])


class HitsTest(unittest.TestCase):
    def test_entry_hits_label_and_line(self):
        hits = inventory.entry_hits("C.java", 'x\n@PostMapping("/pay")\n', "java-spring", patterns.JAVA_SPRING)
        self.assertEqual(hits, [{"path": "C.java", "line": 2, "stack": "java-spring", "kind": "route",
                                 "label": '"/pay"'}])

    def test_wrapped_entry_reported_on_first_line(self):
        text = 'x = 1\n@router.post(\n    "/cards/{card_id}/refund",\n    response_model=RefundOut,\n)\n'
        hits = inventory.entry_hits("app/api/cards.py", text, "python", patterns.PYTHON)
        self.assertEqual([(h["kind"], h["line"]) for h in hits], [("route", 2)])
        self.assertTrue(hits[0]["label"].startswith('"/cards/{card_id}/refund"'))

    def test_wrapped_entry_inside_another_call_reported_once(self):
        text = "register(\n  app.get('/cards', list),\n)\n"
        hits = inventory.entry_hits("a.ts", text, "node-backend", patterns.NODE_BACKEND)
        self.assertEqual([(h["kind"], h["line"]) for h in hits], [("route", 2)])

    def test_wrapped_nest_decorator_gets_its_path(self):
        text = "  @Get(\n    ':id/refunds',\n  )\n  refunds() {}\n"
        hits = inventory.entry_hits("cards.controller.ts", text, "node-backend", patterns.NODE_BACKEND)
        self.assertEqual([(h["kind"], h["line"]) for h in hits], [("route", 1)])
        self.assertIn("':id/refunds'", hits[0]["label"])

    def test_wrapped_spring_annotation_gets_its_path(self):
        text = '@GetMapping(\n    value = "/cards/{id}",\n    produces = "application/json"\n)\nCard show() {}\n'
        hits = inventory.entry_hits("C.java", text, "java-spring", patterns.JAVA_SPRING)
        self.assertEqual([(h["kind"], h["line"]) for h in hits], [("route", 1)])
        self.assertTrue(hits[0]["label"].startswith('value = "/cards/{id}"'))

    def test_join_stops_after_join_lines(self):
        text = "router.get(\n" + "\n" * inventory.JOIN_LINES + "  '/cards', list)\n"
        self.assertEqual(inventory.entry_hits("a.ts", text, "node-backend", patterns.NODE_BACKEND), [])

    def test_entry_path_filter(self):
        line = "path('cards/', views.cards)"
        self.assertEqual(inventory.entry_hits("app/views.py", line, "python", patterns.PYTHON), [])
        self.assertEqual(len(inventory.entry_hits("app/urls.py", line, "python", patterns.PYTHON)), 1)

    def test_file_entries(self):
        hits = inventory.file_entries("pages/api/pay.js", "node-backend", patterns.NODE_BACKEND)
        self.assertEqual([h["kind"] for h in hits], ["route-file"])
        self.assertEqual(inventory.file_entries("lib/pay.js", "node-backend", patterns.NODE_BACKEND), [])

    def test_nuxt_server_route_files(self):
        for path in ("server/api/cards/[id].get.ts", "apps/web/server/routes/feed.xml.ts"):
            hits = inventory.file_entries(path, "node-backend", patterns.NODE_BACKEND)
            self.assertEqual([h["kind"] for h in hits], ["route-file"], path)
        self.assertEqual(inventory.file_entries("server/utils/db.ts", "node-backend", patterns.NODE_BACKEND), [])

    def test_named_routers_are_routes(self):
        for line in ("cardsRouter.get('/cards', list)", "admin_routes.post('/refund', refund)",
                     "this.router.delete('/cards/:id', remove)"):
            kinds = {h["kind"] for h in inventory.entry_hits("a.ts", line, "node-backend", patterns.NODE_BACKEND)}
            self.assertIn("route", kinds, line)
        for line in ("cache.get('/cards')", "params.get('id')"):
            self.assertEqual(inventory.entry_hits("a.ts", line, "node-backend", patterns.NODE_BACKEND), [], line)

    def test_routers_under_any_name_are_routes(self):
        spec = patterns.NODE_BACKEND
        for declaration, route, label in (
                ("const users = new Router({ prefix: '/users' })", "users.get('/:id', show)", "'/:id'"),
                ("const v1 = new Hono<{ Bindings: Env }>()", "v1.post('/cards', create)", "'/cards'"),
                ("const admin: Router = express.Router()", "admin.delete('/cards/:id', remove)", "'/cards/:id'")):
            hits = inventory.entry_hits("a.ts", declaration + "\n" + route + "\n", "node-backend", spec)
            self.assertEqual([(h["kind"], h["line"], h["label"]) for h in hits], [("route", 2, label)], route)

    def test_other_objects_are_not_routers(self):
        text = "const users = await db.find()\nusers.get('/cards')\nconst map = new Map()\nmap.get('/x')\n"
        self.assertEqual(inventory.entry_hits("a.ts", text, "node-backend", patterns.NODE_BACKEND), [])
        self.assertEqual(inventory.named_router_entries(text, patterns.PYTHON), [])

    def test_next_pages_data_functions(self):
        spec = patterns.NODE_BACKEND
        for line in ("export async function getStaticProps({ params }) {",
                     "export const getServerSideProps = async (ctx) => {",
                     "CardPage.getInitialProps = async (ctx) => {",
                     "  static async getInitialProps(ctx) {"):
            hits = inventory.entry_hits("pages/cards.tsx", line, "node-backend", spec)
            self.assertEqual([h["kind"] for h in hits], ["route"], line)
        for line in ("const appProps = await App.getInitialProps(appContext)",
                     "if (Page.getInitialProps === undefined) {"):
            self.assertEqual(inventory.entry_hits("pages/_app.tsx", line, "node-backend", spec), [], line)

    def test_route_object_label_is_its_path(self):
        line = "server.route({ method: 'GET', path: '/cards/{id}', handler })"
        hits = inventory.entry_hits("a.js", line, "node-backend", patterns.NODE_BACKEND)
        self.assertEqual([h["label"] for h in hits], ["'/cards/{id}'"])

    def test_loader_and_load_exports_need_route_modules(self):
        spec = patterns.NODE_BACKEND
        loader = "export async function loader() {}"
        load = "export const load = async () => {}"
        self.assertEqual(inventory.entry_hits("app/utils/data.ts", loader, "node-backend", spec), [])
        self.assertEqual(len(inventory.entry_hits("app/routes/cards.tsx", loader, "node-backend", spec)), 1)
        self.assertEqual(inventory.entry_hits("src/lib/cards.ts", load, "node-backend", spec), [])
        self.assertEqual(inventory.entry_hits("src/routes/cards/+page.ts", load, "node-backend", spec), [])
        self.assertEqual(len(inventory.entry_hits("src/routes/cards/+page.server.ts", load, "node-backend", spec)), 1)

    def test_client_annotations_are_not_functional_routes(self):
        for line in ('@GET("users/{id}")', '    @POST("payments")'):
            self.assertEqual(inventory.entry_hits("Api.java", line, "java-spring", patterns.JAVA_SPRING), [], line)

    def test_next_middleware_and_proxy_files(self):
        for path in ("middleware.ts", "src/middleware.ts", "apps/web/proxy.ts"):
            hits = inventory.file_entries(path, "node-backend", patterns.NODE_BACKEND)
            self.assertEqual([h["kind"] for h in hits], ["middleware"], path)

    def test_laravel_route_files(self):
        for path in ("routes/web.php", "routes/api.php", "app/routes/channels.php"):
            hits = inventory.file_entries(path, "php", patterns.PHP)
            self.assertEqual([h["kind"] for h in hits], ["route-file"], path)
        self.assertEqual(inventory.file_entries("routes/console.php", "php", patterns.PHP), [])

    def test_livewire_entry_needs_livewire_path(self):
        line = "class Alert extends Component"
        self.assertEqual(inventory.entry_hits("app/View/Components/Alert.php", line, "php", patterns.PHP), [])
        self.assertEqual(len(inventory.entry_hits("app/Livewire/Alert.php", line, "php", patterns.PHP)), 1)

    def test_pipeline_files(self):
        for path in (".github/workflows/release.yaml", ".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml",
                     ".circleci/config.yml"):
            hits = inventory.file_entries(path, "iac-ci", patterns.IAC_CI)
            self.assertEqual([h["kind"] for h in hits], ["pipeline"], path)
        self.assertEqual(inventory.file_entries(".github/dependabot.yml", "iac-ci", patterns.IAC_CI), [])

    def test_triggers_only_in_workflows(self):
        line = "  workflow_dispatch:"
        self.assertEqual(inventory.entry_hits("docs/notes.yml", line, "iac-ci", patterns.IAC_CI), [])
        hits = inventory.entry_hits(".github/workflows/a.yml", line, "iac-ci", patterns.IAC_CI)
        self.assertEqual([h["label"] for h in hits], ["workflow_dispatch"])

    def test_safe_workflow_lines_are_not_triggers(self):
        for line in ("on: push", "on:\n  push:\n  pull_request:"):
            self.assertEqual(inventory.entry_hits(".github/workflows/a.yml", line, "iac-ci", patterns.IAC_CI), [])

    def test_edge_function_files(self):
        hits = inventory.file_entries("supabase/functions/pay/index.ts", "baas", patterns.BAAS)
        self.assertEqual([h["kind"] for h in hits], ["edge-function"])
        self.assertEqual(inventory.file_entries("supabase/functions/_shared/index.ts", "baas", patterns.BAAS), [])

    def test_entry_hit(self):
        match = re.search(r"(?P<label>\w+)", "pay")
        self.assertEqual(inventory.entry_hit("a.ts", 3, "node-backend", "route", match),
                         {"path": "a.ts", "line": 3, "stack": "node-backend", "kind": "route", "label": "pay"})

    def test_server_module_exports_are_actions(self):
        text = ("// actions\n'use server'\n\nimport { db } from './db'\n"
                "export async function deleteCard(id) {}\nexport const renameCard = async (id, n) => {}\n")
        hits = inventory.conditional_entry_hits("app/actions.ts", text, "node-backend", patterns.NODE_BACKEND)
        self.assertEqual([(h["kind"], h["label"], h["line"]) for h in hits],
                         [("server-action", "deleteCard", 5), ("server-action", "renameCard", 6)])

    def test_exports_without_use_server_are_not_actions(self):
        text = "import x from 'y'\nexport async function helper() {}\nconst s = 'use server'\n"
        self.assertEqual(inventory.conditional_entry_hits("lib/a.ts", text, "node-backend", patterns.NODE_BACKEND),
                         [])

    def test_inline_use_server_is_one_action(self):
        text = "export default function Page() {\n  async function save(f) {\n    'use server'\n  }\n}\n"
        hits = inventory.entry_hits("app/page.tsx", text, "node-backend", patterns.NODE_BACKEND)
        self.assertEqual([(h["kind"], h["line"]) for h in hits], [("server-action", 3)])

    def test_conditional_entries_optional(self):
        self.assertEqual(inventory.conditional_entry_hits("a.go", "x", "go", patterns.GO), [])

    def test_public_secret_skips_public_client_keys(self):
        spec = patterns.WEB_FRONTEND
        for line in ("process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY", "import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY"):
            self.assertEqual(inventory.sink_hits("a.ts", line, "web-frontend", spec), [], line)
        for line in ("process.env.NEXT_PUBLIC_SUPABASE_SERVICE_KEY", "process.env.EXPO_PUBLIC_STRIPE_SECRET"):
            kinds = [h["kind"] for h in inventory.sink_hits("a.ts", line, "web-frontend", spec)]
            self.assertEqual(kinds, ["public-secret"], line)

    def test_sql_policy_lines_are_scanned(self):
        text = ("create policy p on public.cards for update\n"
                "  using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');\n")
        hits = inventory.sink_hits("supabase/migrations/1.sql", text, "baas", patterns.BAAS)
        self.assertEqual([(h["kind"], h["line"]) for h in hits], [("policy", 1), ("user-metadata", 2)])

    def test_rest_query_parameters_are_not_resolvers(self):
        for line in ("  findAll(@Query() query: ListCardsDto) {", "    @Query() query: ListCardsDto,",
                     "    @Query('page') page: string,"):
            kinds = {h["kind"] for h in inventory.entry_hits("a.ts", line, "node-backend", patterns.NODE_BACKEND)}
            self.assertNotIn("resolver", kinds, line)

    def test_php_method_calls_are_not_builtin_sinks(self):
        for line in ("$pdo->exec('SET NAMES utf8');", "$this->system('x');", "Hash::make($password);",
                     "$process->run();"):
            kinds = {h["kind"] for h in inventory.sink_hits("a.php", line, "php", patterns.PHP)}
            self.assertNotIn("command", kinds, line)
            self.assertNotIn("weak-crypto", kinds, line)

    def test_php_static_include_is_not_a_sink(self):
        for line in ("require __DIR__ . '/vendor/autoload.php';", "require_once 'config.php';"):
            self.assertEqual(inventory.sink_hits("a.php", line, "php", patterns.PHP), [], line)

    def test_python_percent_formatting_is_a_sink(self):
        for line in ('cursor.execute("select * from t where name = \'%s\'" % (name,))',
                     "cursor.execute('select * from t where id = %d' %(id,))",
                     "cursor.execute(QUERY % (card_id,))",
                     "db.execute(sql_template % (a, b))",
                     "cursor.execute(\n    QUERY\n    % (card_id,)\n)\n"):
            kinds = [h["kind"] for h in inventory.sink_hits("a.py", line, "python", patterns.PYTHON)]
            self.assertEqual(kinds, ["sql"], line)

    def test_python_query_parameters_are_not_sinks(self):
        for line in ('cursor.execute("select * from t where id = %(id)s", {"id": i})',
                     "cursor.execute('update t set a = %(a)s where id = %(id)s', params)",
                     'cursor.execute("select * from t where name = \'%(name)s\'", {"name": n})',
                     'cursor.execute("select * from t where id = %s and b = %s", (a, b))'):
            self.assertEqual(inventory.sink_hits("a.py", line, "python", patterns.PYTHON), [], line)

    def test_pinned_ci_and_images_are_not_sinks(self):
        for path, line in ((".github/workflows/a.yml", "      - uses: actions/checkout@" + "a" * 40 + " # v4"),
                           (".github/workflows/a.yml", "      - uses: ./.github/actions/setup"),
                           (".github/workflows/a.yml", "        run: echo \"${{ github.sha }}\""),
                           (".github/workflows/a.yml", "      contents: read"),
                           ("Dockerfile", "FROM node:20@sha256:" + "b" * 64),
                           ("Dockerfile", "FROM scratch"),
                           ("Dockerfile", "USER node"),
                           ("main.tf", '  password = var.db_password'),
                           ("sg.tf", '    cidr_blocks = ["10.0.0.0/8"]')):
            self.assertEqual(inventory.sink_hits(path, line, "iac-ci", patterns.IAC_CI), [], line)

    def test_sink_hits_area(self):
        hits = inventory.sink_hits("a.py", "os.system(cmd)", "python", patterns.PYTHON)
        self.assertEqual([(h["kind"], h["area"], h["line"]) for h in hits], [("command", "injection-input", 1)])

    def test_wrapped_sink_reported_on_first_line_with_its_text(self):
        text = "x = 1\nreturn db.query(\n  `select * from cards where id = ${id}`\n);\n"
        hits = inventory.sink_hits("a.js", text, "node-backend", patterns.NODE_BACKEND)
        self.assertEqual([(h["kind"], h["line"]) for h in hits], [("sql", 2)])
        self.assertEqual(hits[0]["text"], "return db.query( `select * from cards where id = ${id}` );")

    def test_wrapped_python_sql_sinks(self):
        for text in ('cursor.execute(\n    f"select * from t where id = {card_id}"\n)\n',
                     "cursor.execute(\n    \"select * from t where name = '%s'\" % (name,)\n)\n",
                     "cursor.execute(\n    \"select * from t where name = '{}'\".format(name)\n)\n"):
            hits = inventory.sink_hits("a.py", text, "python", patterns.PYTHON)
            self.assertEqual([(h["kind"], h["line"]) for h in hits], [("sql", 1)], text)

    def test_wrapped_parameterised_query_is_not_a_sink(self):
        for path, text, stack, spec in (
                ("a.py", 'cursor.execute(\n    "select * from t where id = %s",\n    (card_id,),\n)\n', "python",
                 patterns.PYTHON),
                ("a.js", "db.query(\n  'select * from t where id = $1',\n  [id],\n);\n", "node-backend",
                 patterns.NODE_BACKEND)):
            self.assertEqual(inventory.sink_hits(path, text, stack, spec), [], text)

    def test_wrapped_sink_inside_another_call_reported_once(self):
        text = "send(\n  db.query(`select * from t where id = ${id}`),\n)\n"
        hits = inventory.sink_hits("a.js", text, "node-backend", patterns.NODE_BACKEND)
        self.assertEqual([(h["kind"], h["line"]) for h in hits], [("sql", 2)])

    def test_dedupe(self):
        hits = [{"a": 1, "b": 2, "s": "x"}, {"a": 1, "b": 2, "s": "y"}, {"a": 2, "b": 2, "s": "z"}]
        self.assertEqual([h["s"] for h in inventory.dedupe(hits, ("a", "b"))], ["x", "z"])

    def test_assign_surfaces_numbers_repeats(self):
        entries = [{"path": "C.java", "kind": "route", "label": "@GetMapping"} for _ in range(2)]
        surfaces = [e["surface"] for e in inventory.assign_surfaces(entries)]
        self.assertEqual(surfaces, ["C.java#route @GetMapping", "C.java#route @GetMapping (2)"])


class ScanTest(TempRepo):
    def test_scan_file_respects_extensions(self):
        write(self.root, "a.py", "os.system(x)")
        self.assertEqual(inventory.scan_file(self.root, "a.py", ["node-backend"]), ([], []))
        _, sinks = inventory.scan_file(self.root, "a.py", ["python"])
        self.assertEqual(len(sinks), 1)

    def test_scan_repo_dedupes_shared_stacks(self):
        write(self.root, "src/a.js", "eval(input)\n")
        entries, sinks = inventory.scan_repo(self.root, ["src/a.js"], ["node-backend", "web-frontend"])
        self.assertEqual(entries, [])
        self.assertEqual([(s["kind"], s["line"]) for s in sinks], [("code", 1)])


class BuildTest(TempRepo):
    def make_repo(self):
        write(self.root, "package.json", '{"dependencies": {"express": "4"}}')
        write(self.root, "src/routes.js", "router.get('/cards/:id', h)\nexec(cmd)\n")
        write(self.root, "src/routes.test.js", "exec(cmd)\n")

    def test_build_inventory(self):
        self.make_repo()
        inv = inventory.build_inventory(self.root)
        self.assertEqual(inv["stacks"], ["node-backend"])
        self.assertEqual(inv["modules"], ["src/routes.js"])
        self.assertEqual(inv["entry_points"][0]["surface"], "src/routes.js#route '/cards/:id'")
        self.assertEqual([s["path"] for s in inv["sinks"]], ["src/routes.js"])

    def test_build_inventory_stack_override_and_only(self):
        self.make_repo()
        inv = inventory.build_inventory(self.root, ["python"], ["src/"])
        self.assertEqual((inv["stacks"], inv["entry_points"], inv["sinks"]), (["python"], [], []))

    def test_git_state(self):
        if shutil.which("git") is None:
            self.skipTest("git not installed")
        self.make_repo()
        subprocess.run(["git", "-C", self.root, "init", "-q"], check=True)
        head, dirty = inventory.git_state(self.root)
        self.assertIsNone(head)
        self.assertTrue(dirty)
        self.assertEqual(inventory.git_files(self.root), [])

    def test_summary(self):
        self.make_repo()
        result = inventory.summary(inventory.build_inventory(self.root))
        self.assertEqual(result["entry_points"], {"route": 1})
        self.assertEqual(result["sinks"], {"injection-input": 1})
        self.assertEqual(result["sink_files"], 1)


class CliTest(TempRepo):
    def run_main(self, args):
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            code = inventory.main(args)
        return code, out.getvalue()

    def test_normalize_prefix(self):
        self.assertEqual(inventory.normalize_prefix(".\\src\\api"), "src/api")
        self.assertEqual(inventory.normalize_prefix(".github/"), ".github/")

    def test_parse_args(self):
        options = inventory.parse_args(["repo", "--stack", "go", "--only", "src/"])
        self.assertEqual((options.stack, options.only), (["go"], ["src/"]))
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertIsNone(inventory.parse_args(["repo", "--stack", "cobol"]))

    def test_bad_repo_returns_2(self):
        self.assertEqual(self.run_main([os.path.join(self.root, "missing")])[0], 2)

    def test_out_writes_file(self):
        write(self.root, "go.mod", "module x")
        out_file = os.path.join(self.root, "out", "inventory.json")
        code, printed = self.run_main([self.root, "--out", out_file])
        self.assertEqual(code, 0)
        with open(out_file, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["stacks"], ["go"])
        self.assertIn('"files_scanned"', printed)


class ListViewTest(TempRepo):
    def build(self):
        write(self.root, "package.json", "{}")
        write(self.root, "routes/users.js", "router.get('/users/:id', show)\nconst rows = db.query(sql + id)\n")
        write(self.root, "routes/auth.js", "res.redirect(req.query.next)\nrouter.post('/login', login)\n")
        return inventory.build_inventory(self.root, ["node-backend"])

    def listing(self, data, view="all"):
        path = os.path.join(self.root, "inv.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        args = [path] if view == "all" else [path, view]
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(inventory.main(["--list"] + args), 0)
        return out.getvalue()

    def test_every_hit_appears_once(self):
        data = self.build()
        text = self.listing(data)
        self.assertTrue(data["entry_points"] and data["sinks"])
        self.assertEqual(len(re.findall(r"^  E ", text, re.M)), len(data["entry_points"]))
        self.assertEqual(len(re.findall(r"^  S ", text, re.M)), len(data["sinks"]))
        for path in data["modules"]:
            self.assertEqual(text.splitlines().count(path), 1)

    def test_views(self):
        data = self.build()
        self.assertNotIn("  E ", self.listing(data, "sinks"))
        self.assertNotIn("  S ", self.listing(data, "entries"))
        modules = self.listing(data, "modules").splitlines()
        self.assertEqual(modules[1:], data["modules"])

    def test_sink_lines_carry_no_text(self):
        data = self.build()
        text = self.listing(data)
        for sink in data["sinks"]:
            self.assertNotIn(sink["text"], text)
        for line in re.findall(r"^  S .*$", text, re.M):
            self.assertEqual(len(line.split()), 4)

    def test_same_output_twice(self):
        data = self.build()
        self.assertEqual(self.listing(data), self.listing(data))

    def test_two_route_example(self):
        data = {
            "repo": "app", "source_ref": None, "dirty": False, "stacks": ["node-backend"], "only": [],
            "files_scanned": 2, "modules": ["routes/users.js"],
            "entry_points": [
                {"path": "routes/users.js", "line": 3, "stack": "node-backend", "kind": "route",
                 "label": '"/users/:id"'},
                {"path": "routes/users.js", "line": 7, "stack": "node-backend", "kind": "route",
                 "label": '"/login"'}],
            "sinks": [
                {"path": "routes/users.js", "line": 4, "stack": "node-backend", "kind": "sql",
                 "area": "injection-input", "text": "const rows = await db.query(...);"},
                {"path": "routes/users.js", "line": 8, "stack": "node-backend", "kind": "redirect",
                 "area": "access-control", "text": "res.redirect(req.query.next);"}],
        }
        self.assertEqual(self.listing(data), (
            "app | node-backend | 1 module, 2 entry points, 2 sinks\n"
            "routes/users.js\n"
            '  E 3 route "/users/:id"\n'
            '  E 7 route "/login"\n'
            "  S 4 sql injection-input\n"
            "  S 8 redirect access-control\n"))

    def test_deep_surfaces_rebuild_from_the_list(self):
        write(self.root, "package.json", "{}")
        write(self.root, "routes/a.js", "router.get('/a', one)\nrouter.get('/a', two)\nrouter.get('/b', three)\n")
        data = inventory.build_inventory(self.root, ["node-backend"])
        self.assertIn(" (2)", "".join(e["surface"] for e in data["entry_points"]))
        rebuilt, path = [], None
        for line in self.listing(data, "entries").splitlines()[1:]:
            if not line.startswith("  "):
                path = line
                continue
            _, number, kind, label = line.strip().split(" ", 3)
            rebuilt.append("%s#%s %s" % (path, kind, label))
        self.assertEqual(sorted(rebuilt), sorted(e["surface"] for e in data["entry_points"]))

    def test_bad_arguments_return_2(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(inventory.main(["--list"]), 2)
            self.assertEqual(inventory.main(["--list", os.path.join(self.root, "missing.json")]), 2)


if __name__ == "__main__":
    unittest.main()
