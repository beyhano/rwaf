// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
(function () {
  "use strict";

  const EXPIRY_SOON_DAYS = 30;
  const EXPIRY_SOON_MS = EXPIRY_SOON_DAYS * 24 * 60 * 60 * 1000;
  const DOM_PROPS = new Set([
    "value",
    "checked",
    "disabled",
    "hidden",
    "required",
    "selected",
    "novalidate",
    "spellcheck",
    "multiple",
    "readOnly",
  ]);

  const I18N = {
    "tr": {
      "rwaf — Admin Console": "rwaf — Yönetici Konsolu",
      "rwaf edge control": "rwaf kenar kontrolü",
      "rwaf admin console · edge proxy and WAF control plane": "rwaf yönetici konsolu · kenar proxy ve WAF kontrol düzlemi",
      "Skip to main content": "Ana içeriğe geç",
      "Initializing console…": "Konsol başlatılıyor…",
      "Console could not start.": "Konsol başlatılamadı.",
      "Retry connection": "Bağlantıyı yeniden dene",
      "Sign in": "Giriş yap",
      "Set up admin account": "Yönetici hesabı oluştur",
      "No admin account exists yet. Create the single administrator for this console.": "Henüz yönetici hesabı yok. Bu konsol için tek yönetici hesabını oluştur.",
      "Enter admin credentials to manage proxy hosts, certificates and WAF policy.": "Proxy host'larını, sertifikaları ve WAF politikasını yönetmek için yönetici bilgilerini gir.",
      "Admin username": "Yönetici kullanıcı adı",
      "Username": "Kullanıcı adı",
      "Password": "Parola",
      "min. 8 characters": "en az 8 karakter",
      "Confirm password": "Parolayı doğrula",
      "Create admin account": "Yönetici hesabı oluştur",
      "Same-origin API · HttpOnly session cookie · CSRF-protected mutations": "Aynı kaynaklı API · HttpOnly oturum çerezi · CSRF korumalı değişiklikler",
      "Username is required.": "Kullanıcı adı gerekli.",
      "Password must be at least 8 characters.": "Parola en az 8 karakter olmalıdır.",
      "Passwords do not match.": "Parolalar eşleşmiyor.",
      "Creating account…": "Hesap oluşturuluyor…",
      "Admin account created.": "Yönetici hesabı oluşturuldu.",
      "Setup failed.": "Kurulum başarısız.",
      "Enter both username and password.": "Kullanıcı adı ve parolayı birlikte gir.",
      "Signing in…": "Giriş yapılıyor…",
      "Sign in failed.": "Giriş başarısız.",
      "Log out": "Çıkış yap",
      "Logout failed.": "Çıkış başarısız.",
      "Session expired or unauthorized. Sign in again.": "Oturum süresi doldu veya yetkisiz. Tekrar giriş yap.",
      "Running rwaf version": "Çalışan rwaf sürümü",
      "Language": "Dil",
      "Dashboard": "Panel",
      "Proxy Hosts": "Proxy Host'lar",
      "SSL Certificates": "SSL Sertifikaları",
      "Settings": "Ayarlar",
      "Overview": "Genel bakış",
      "Routing": "Yönlendirme",
      "TLS": "TLS",
      "Policy": "Politika",
      "Maintenance": "Bakım",
      "Custom": "Özel",
      "Automated": "Otomatik",
      "Store": "Depo",
      "Live edge proxy and certificate status.": "Canlı kenar proxy ve sertifika durumu.",
      "Map domains to upstream services and toggle WAF per host.": "Alan adlarını üst kaynaklara eşle ve her host için WAF'ı aç/kapat.",
      "Upload custom PEM certificates or request automated issuance.": "Özel PEM sertifikaları yükle veya otomatik oluşturma iste.",
      "WAF rule engine, rate limiting and IP blacklist. Changes apply live.": "WAF kural motoru, hız sınırlama ve IP kara listesi. Değişiklikler canlı uygulanır.",
      "Configured proxy hosts": "Yapılandırılmış proxy host'ları",
      "Installed certificates": "Kurulu sertifikalar",
      "WAF and traffic settings": "WAF ve trafik ayarları",
      "Custom WAF rules": "Özel WAF kuralları",
      "Traffic controls": "Trafik kontrolleri",
      "Certificate watch": "Sertifika takibi",
      "Software update": "Yazılım güncellemesi",
      "Actions": "İşlemler",
      "Domains": "Alan adları",
      "Upstream": "Üst kaynak",
      "Certificate": "Sertifika",
      "WAF": "WAF",
      "Status": "Durum",
      "Source": "Kaynak",
      "Expires": "Bitiş",
      "Remaining": "Kalan",
      "Last error": "Son hata",
      "ID": "ID",
      "Category": "Kategori",
      "Kind": "Tür",
      "Pattern": "Desen",
      "Score": "Puan",
      "Proxy hosts": "Proxy host'lar",
      "Certificates": "Sertifikalar",
      "Refresh": "Yenile",
      "Retry": "Tekrar dene",
      "Delete": "Sil",
      "Edit": "Düzenle",
      "Enable": "Etkinleştir",
      "Disable": "Devre dışı bırak",
      "Remove": "Kaldır",
      "Enable proxy host {label}": "{label} proxy host'unu etkinleştir",
      "Disable proxy host {label}": "{label} proxy host'unu devre dışı bırak",
      "Edit proxy host {label}": "{label} proxy host'unu düzenle",
      "Delete proxy host {label}": "{label} proxy host'unu sil",
      "Delete certificate for {label}": "{label} sertifikasını sil",
      "Certificate ID: {id}": "Sertifika ID: {id}",
      "routes on the edge": "kenardaki rotalar",
      "stored TLS records": "kayıtlı TLS kayıtları",
      "Expiring ≤ {days} days": "≤ {days} gün içinde biten",
      "Certificates expiring within {days} days": "{days} gün içinde süresi dolan sertifikalar",
      "action recommended": "işlem önerilir",
      "all clear": "sorun yok",
      "No certificates expiring soon.": "Yakında süresi dolacak sertifika yok.",
      "All stored certificates are valid for more than 30 days.": "Kayıtlı tüm sertifikalar 30 günden uzun süre geçerli.",
      "OK": "Tamam",
      "expired {days}d ago": "{days} gün önce süresi doldu",
      "expires today": "bugün sona eriyor",
      "in {days} days": "{days} gün içinde",
      "Upload certificate": "Sertifika yükle",
      "Request Let's Encrypt certificate": "Let's Encrypt sertifikası iste",
      "Request certificate": "Sertifika iste",
      "Certificate PEM": "Sertifika PEM",
      "Private key PEM": "Özel anahtar PEM",
      "Domain": "Alan adı",
      "Comma or newline separated. Must match the certificate SANs.": "Virgül veya satır sonuyla ayrılmış. Sertifika SAN'larıyla eşleşmelidir.",
      "Public certificate chain in PEM format.": "PEM biçiminde genel sertifika zinciri.",
      "Key material is sent once and never returned by the API.": "Anahtar materyali bir kez gönderilir ve API tarafından hiç döndürülmez.",
      "HTTP-01 validation requires a reachable HTTP listener on port 80.": "HTTP-01 doğrulaması 80 portunda erişilebilir bir HTTP dinleyicisi gerektirir.",
      "Automated issuance is available when ACME is configured on the server. Custom upload works now.": "Sunucuda ACME yapılandırıldığında otomatik oluşturma kullanılabilir. Özel yükleme şimdi çalışır.",
      "Certificate uploaded.": "Sertifika yüklendi.",
      "Certificate deleted.": "Sertifika silindi.",
      "Certificate request accepted. Issuance is pending.": "Sertifika isteği kabul edildi. Oluşturma bekliyor.",
      "Let's Encrypt request accepted.": "Let's Encrypt isteği kabul edildi.",
      "Certificate request failed.": "Sertifika isteği başarısız.",
      "Upload failed.": "Yükleme başarısız.",
      "Upload new manual certificate…": "Yeni manuel sertifika yükle…",
      "Uploading…": "Yükleniyor…",
      "Requesting…": "İsteniyor…",
      "No certificates installed.": "Kurulu sertifika yok.",
      "Upload a PEM certificate and key to enable HTTPS for proxy hosts.": "Proxy host'lar için HTTPS'i etkinleştirmek üzere bir PEM sertifika ve anahtarı yükleyin.",
      "Delete certificate": "Sertifikayı sil",
      "Remove the certificate for {domains}? Hosts referencing it must be updated first.": "{domains} için sertifika kaldırılsın mı? Ona başvuran host'lar önce güncellenmelidir.",
      "Automatic issuance is not available ({error}). Upload a custom certificate in the meantime.": "Otomatik oluşturma kullanılamıyor ({error}). Bu arada özel bir sertifika yükleyin.",
      "Add proxy host": "Proxy host ekle",
      "Edit proxy host": "Proxy host'u düzenle",
      "Save host": "Host'u kaydet",
      "Create host": "Host oluştur",
      "Saving…": "Kaydediliyor…",
      "Comma or newline separated hostnames routed to this upstream.": "Bu üst kaynağa yönlendirilen, virgül veya satır sonuyla ayrılmış ana makine adları.",
      "Upstream scheme": "Üst kaynak şeması",
      "Upstream host": "Üst kaynak host",
      "Upstream port": "Üst kaynak portu",
      "Protocol used to contact the upstream service.": "Üst kaynak servisle iletişim için kullanılan protokol.",
      "Hostname or IP address of the backend.": "Arka uç servisin ana makine adı veya IP adresi.",
      "1–65535.": "1–65535.",
      "Enable SSL certificate": "SSL sertifikasını etkinleştir",
      "Serve HTTPS for these domains using a certificate.": "Bu alan adları için bir sertifika kullanarak HTTPS sun.",
      "Certificate source": "Sertifika kaynağı",
      "Choose automatic Let's Encrypt (ACME) issuance or a manual PEM certificate.": "Otomatik Let's Encrypt (ACME) oluşturmayı veya manuel bir PEM sertifikasını seçin.",
      "Let's Encrypt (ACME)": "Let's Encrypt (ACME)",
      "Manual SSL certificate": "Manuel SSL sertifikası",
      "Manual certificate": "Manuel sertifika",
      "Select an uploaded manual certificate or upload a new one.": "Yüklenmiş bir manuel sertifika seçin veya yeni bir tane yükleyin.",
      "Select a manual certificate or upload a new one.": "Bir manuel sertifika seçin veya yeni bir tane yükleyin.",
      "Paste the manual certificate PEM.": "Manuel sertifika PEM'ini yapıştır.",
      "Manual certificate PEM": "Manuel sertifika PEM",
      "Manual private key PEM": "Manuel özel anahtar PEM",
      "Paste the manual private key PEM.": "Manuel özel anahtar PEM'ini yapıştır.",
      "PEM certificate chain covering the domains above.": "Yukarıdaki alan adlarını kapsayan PEM sertifika zinciri.",
      "Key material is stored in state and never returned by the API.": "Anahtar materyali durumda saklanır ve API tarafından hiç döndürülmez.",
      "Saves the host and requests a Let's Encrypt (ACME HTTP-01) certificate for the domains above. Requires acme.email in config.json and port 80 reachable from the internet. An existing matching ACME certificate is reused.": "Host'u kaydeder ve yukarıdaki alan adları için bir Let's Encrypt (ACME HTTP-01) sertifikası ister. config.json içinde acme.email ve internetten 80 portuna erişilebilirlik gerektirir. Eşleşen mevcut bir ACME sertifikası yeniden kullanılır.",
      "(not found)": "(bulunamadı)",
      "A certificate already covers one of these domains ({cert}). Delete it on SSL Certificates or choose Manual SSL certificate.": "Bir sertifika bu alan adlarından birini zaten kapsıyor ({cert}). SSL Sertifikaları sayfasından silin veya Manual SSL certificate seçin.",
      "Existing certificate ({cert}) is also used by another host. Change that host first or manage it on SSL Certificates.": "Mevcut sertifika ({cert}) başka bir host tarafından da kullanılıyor. Önce o host'u değiştirin veya SSL Sertifikaları sayfasından yönetin.",
      "Proxy host enabled": "Proxy host etkin",
      "When disabled, requests for these domains are not proxied and fall back to the default route.": "Devre dışı bırakıldığında bu alan adları için istekler proxy'lenmez ve varsayılan rotaya düşer.",
      "WAF protection enabled": "WAF koruması etkin",
      "Apply WAF inspection and rate limiting to requests for this host.": "Bu host için isteklere WAF incelemesi ve hız sınırlaması uygula.",
      "Failed to save proxy host.": "Proxy host kaydedilemedi.",
      "Proxy host created.": "Proxy host oluşturuldu.",
      "Proxy host updated.": "Proxy host güncellendi.",
      "Proxy host deleted.": "Proxy host silindi.",
      "Proxy host enabled.": "Proxy host etkinleştirildi.",
      "Proxy host disabled.": "Proxy host devre dışı bırakıldı.",
      "Failed to update proxy host.": "Proxy host güncellenemedi.",
      "Delete proxy host": "Proxy host'u sil",
      "Delete host": "Host'u sil",
      "Remove the route for {domains}? Requests for these domains will fall back to the default route.": "{domains} rotası kaldırılsın mı? Bu alan adlarına gelen istekler varsayılan rotaya düşecek.",
      "No proxy hosts configured.": "Yapılandırılmış proxy host yok.",
      "Add a host to route a domain to an upstream service.": "Bir alan adını üst kaynak servise yönlendirmek için host ekleyin.",
      "Loading proxy hosts…": "Proxy host'lar yükleniyor…",
      "Failed to load proxy hosts.": "Proxy host'lar yüklenemedi.",
      "Loading certificates…": "Sertifikalar yükleniyor…",
      "Failed to load certificates.": "Sertifikalar yüklenemedi.",
      "Loading overview…": "Genel bakış yükleniyor…",
      "Failed to load dashboard.": "Panel yüklenemedi.",
      "Loading settings…": "Ayarlar yükleniyor…",
      "Failed to load settings.": "Ayarlar yüklenemedi.",
      "Loading…": "Yükleniyor…",
      "Request failed.": "İstek başarısız.",
      "Request failed with status {status}.": "İstek {status} durumuyla başarısız.",
      "Network error — the admin server could not be reached.": "Ağ hatası — yönetici sunucusuna ulaşılamadı.",
      "Could not reach the admin API.": "Yönetici API'sine ulaşılamadı.",
      "Retry failed.": "Yeniden deneme başarısız.",
      "Unexpected error.": "Beklenmeyen hata.",
      "Unexpected error: {message}": "Beklenmeyen hata: {message}",
      "Unexpected startup error.": "Beklenmeyen başlatma hatası.",
      "Requests per second": "Saniyedeki istek",
      "Burst size": "Burst boyutu",
      "Anomaly threshold": "Anomali eşiği",
      "Sustained rate limit per client IP.": "İstemci IP başına sürdürülebilir hız sınırı.",
      "Optional. Leave empty for automatic default.": "İsteğe bağlı. Otomatik varsayılan için boş bırakın.",
      "Requests reaching or exceeding this score are blocked.": "Bu puana ulaşan veya geçen istekler engellenir.",
      "Blacklisted IPs": "Kara listedeki IP'ler",
      "One IP address per line.": "Her satıra bir IP adresi.",
      "Automatic": "Otomatik",
      "No custom rules. Builtin rules apply until custom rules are added.": "Özel kural yok. Özel kural eklenene kadar yerleşik kurallar uygulanır.",
      "Rule ID": "Kural ID",
      "Rule category": "Kural kategorisi",
      "Rule kind": "Kural türü",
      "Rule pattern": "Kural deseni",
      "Rule score": "Kural puanı",
      "Remove rule row": "Kural satırını kaldır",
      "Add rule": "Kural ekle",
      "Rule row {row}: score must be a positive integer.": "Kural satırı {row}: puan pozitif bir tam sayı olmalıdır.",
      "Rule row {row}: pattern must not be empty.": "Kural satırı {row}: desen boş olmamalıdır.",
      "Requests per second must be a positive integer.": "Saniyedeki istek pozitif bir tam sayı olmalıdır.",
      "Burst size must be a positive integer or left empty.": "Burst boyutu pozitif bir tam sayı olmalı veya boş bırakılmalıdır.",
      "Anomaly threshold must be a positive integer.": "Anomali eşiği pozitif bir tam sayı olmalıdır.",
      "Save settings": "Ayarları kaydet",
      "Revert changes": "Değişiklikleri geri al",
      "Settings saved and applied live.": "Ayarlar kaydedildi ve canlı uygulandı.",
      "Settings saved and applied.": "Ayarlar kaydedildi ve uygulandı.",
      "Failed to save settings.": "Ayarlar kaydedilemedi.",
      "Current version: ": "Güncel sürüm: ",
      "Check for updates": "Güncellemeleri kontrol et",
      "Checking…": "Kontrol ediliyor…",
      "Update": "Güncelle",
      "Updating…": "Güncelleniyor…",
      "Update to {version}": "{version} sürümüne güncelle",
      "Latest version: {latest}": "En son sürüm: {latest}",
      "a newer release": "daha yeni bir sürüm",
      "latest": "en son",
      "You are on the latest version.": "En son sürümü kullanıyorsunuz.",
      "Could not check for updates: {error}": "Güncellemeler kontrol edilemedi: {error}",
      "request failed": "istek başarısız",
      "Install update": "Güncellemeyi kur",
      "Download and replace the running rwaf binary with {target}? The rwaf service must be restarted manually to apply the update.": "Çalışan rwaf binary'si {target} ile indirilip değiştirilsin mi? Güncellemeyi uygulamak için rwaf servisi elle yeniden başlatılmalıdır.",
      "Update now": "Şimdi güncelle",
      "Downloading and applying update…": "Güncelleme indiriliyor ve uygulanıyor…",
      "Empty update response.": "Boş güncelleme yanıtı.",
      "Updated to {version}.": "{version} sürümüne güncellendi.",
      "the new version": "yeni sürüm",
      "Restart rwaf (systemctl restart rwaf, rc-service rwaf restart, or Restart-ScheduledTask rwaf) to apply.": "Uygulamak için rwaf'ı yeniden başlatın (systemctl restart rwaf, rc-service rwaf restart veya Restart-ScheduledTask rwaf).",
      "Update installed — restart rwaf to apply.": "Güncelleme kuruldu — uygulamak için rwaf'ı yeniden başlatın.",
      "Already up to date.": "Zaten güncel.",
      "Update failed: {error}": "Güncelleme başarısız: {error}",
      "acme": "acme",
      "custom": "özel",
      "active": "etkin",
      "pending": "bekliyor",
      "error": "hata",
      "unknown": "bilinmiyor",
      "on": "açık",
      "off": "kapalı",
      "enabled": "etkin",
      "disabled": "devre dışı",
      "Cancel": "İptal",
      "Confirm": "Onayla",
      "Enter at least one domain.": "En az bir alan adı girin.",
      "Enter the upstream host.": "Üst kaynak host'u girin.",
      "Upstream port must be an integer between 1 and 65535.": "Üst kaynak portu 1 ile 65535 arasında bir tam sayı olmalıdır.",
      "Paste the certificate PEM.": "Sertifika PEM'ini yapıştırın.",
      "Paste the private key PEM.": "Özel anahtar PEM'ini yapıştırın.",
      "Failed to delete certificate.": "Sertifika silinemedi.",
      "Failed to delete proxy host.": "Proxy host silinemedi.",
      "Restarting rwaf service automatically…": "rwaf servisi otomatik olarak yeniden başlatılıyor…",
      "Update installed — rwaf is restarting.": "Güncelleme kuruldu — rwaf yeniden başlatılıyor.",
      "Download and replace the running rwaf binary with {target}? Managed Linux services restart automatically; other setups need a manual restart.": "{target} ile çalışan rwaf binary'si indirilip değiştirilsin mi? Yönetilen Linux servisleri otomatik yeniden başlar; diğer kurulumlarda elle restart gerekir.",
      "none": "yok",
      "Up to date": "Güncel",
      "Update available": "Güncelleme mevcut",
      "Check failed": "Kontrol başarısız",
      "Checking for updates…": "Güncellemeler kontrol ediliyor…",
      "No newer release available.": "Daha yeni bir sürüm yok.",
      "WAF mode": "WAF modu",
      "Block": "Engelle",
      "Monitor (log only)": "İzle (yalnızca log)",
      "Enforce WAF rule blocks (403) or log detections without blocking. Rate limits, IP blacklist and size limits stay active.": "WAF kural engellemelerini (403) uygula veya engellemeden yalnızca logla. Hız sınırı, IP kara listesi ve boyut sınırları aktif kalır.",
      "Max request body (bytes)": "Maks. istek gövdesi (bayt)",
      "Optional (default 10485760 = 10 MiB). Leave empty for unlimited.": "İsteğe bağlı (varsayılan 10485760 = 10 MiB). Sınırsız için boş bırakın.",
      "Unlimited": "Sınırsız",
      "Max request body must be a positive integer or left empty.": "Maks. istek gövdesi pozitif bir tam sayı olmalı veya boş bırakılmalıdır.",
      "Inherit global": "Genel ayarı kullan",
      "Optional per-host override in bytes. Leave empty to use global setting.": "Bayt cinsinden isteğe bağlı host sınırı. Genel ayarı kullanmak için boş bırakın.",
      "Blacklisted IPs / CIDRs": "Kara liste IP / CIDR",
      "One IP address or CIDR range per line (e.g. 203.0.113.10 or 198.51.100.0/24).": "Her satıra bir IP veya CIDR aralığı (örn. 203.0.113.10 veya 198.51.100.0/24).",
      "Allowlisted IPs / CIDRs": "İzin listesi IP / CIDR",
      "Trusted IPs or CIDRs that bypass blacklist, rate limiting and WAF rules.": "Kara liste, hız sınırı ve WAF kurallarını atlayan güvenilir IP/CIDR'ler.",
      "Trusted proxies (CIDRs)": "Güvenilir proxy'ler (CIDR)",
      "Upstream proxy/LB IPs or CIDRs trusted for X-Forwarded-For / X-Real-IP headers.": "X-Forwarded-For / X-Real-IP başlıkları için güvenilen ön proxy/LB IP veya CIDR'leri.",
      "Per-URI requests/sec": "URI başına istek/sn",
      "Optional limit per client IP + host + path. Leave empty to disable.": "İstemci IP + host + yol başına isteğe bağlı limit. Kapatmak için boş bırakın.",
      "Per-URI burst size": "URI başına burst",
      "Optional burst for per-URI limit (defaults to per-URI RPS).": "URI limiti için isteğe bağlı burst (varsayılan: URI RPS).",
      "Disabled": "Kapalı",
      "Per-URI requests per second must be a positive integer or left empty.": "URI başına saniyedeki istek pozitif bir tam sayı olmalı veya boş bırakılmalıdır.",
      "Per-URI burst size must be a positive integer or left empty.": "URI başına burst boyutu pozitif bir tam sayı olmalı veya boş bırakılmalıdır.",
      "Per-URI burst size requires per-URI requests per second.": "URI burst boyutu için URI başına saniyedeki istek girilmelidir.",
      "Target": "Hedef",
      "Rule target": "Kural hedefi",
      "any": "tümü",
      "path": "yol",
      "query": "sorgu",
      "headers": "başlıklar",
      "user_agent": "user_agent",
      "referer": "referer",
      "cookie": "çerez",
      "body": "gövde",
      "Body inspection limit (bytes)": "Gövde tarama sınırı (bayt)",
      "Inspect up to N bytes of JSON/form/text request bodies (default 65536 = 64 KiB, max 10 MiB). Leave empty to disable.": "JSON/form/metin istek gövdelerinin ilk N baytını tara (varsayılan 65536 = 64 KiB, maks 10 MiB). Kapatmak için boş bırakın.",
      "Body inspection limit must be between 1 and 10485760 bytes or left empty.": "Gövde tarama sınırı 1 ile 10485760 bayt arasında olmalı veya boş bırakılmalıdır.",
      "Response security headers": "Yanıt güvenlik başlıkları",
      "Enable security headers": "Güvenlik başlıklarını etkinleştir",
      "Strip leaky server headers (Server, X-Powered-By, etc.) and inject security headers on proxied responses.": "Proxy yanıtlarında sızdırılan sunucu başlıklarını (Server, X-Powered-By vb.) temizle ve güvenlik başlıklarını ekle.",
      "Strip Server / X-Powered-By headers": "Server / X-Powered-By başlıklarını temizle",
      "Remove Server, X-Powered-By, X-AspNet-Version, and X-AspNetMvc-Version from upstream responses.": "Üst kaynak yanıtlarından Server, X-Powered-By, X-AspNet-Version ve X-AspNetMvc-Version başlıklarını kaldır.",
      "Send X-Content-Type-Options: nosniff": "X-Content-Type-Options: nosniff gönder",
      "Prevent MIME-type sniffing by browsers.": "Tarayıcıların MIME türü tahmin etmesini engelle.",
      "X-Frame-Options": "X-Frame-Options",
      "e.g. SAMEORIGIN or DENY. Leave empty to omit.": "Örn. SAMEORIGIN veya DENY. Göndermemek için boş bırakın.",
      "Referrer-Policy": "Referrer-Policy",
      "e.g. strict-origin-when-cross-origin. Leave empty to omit.": "Örn. strict-origin-when-cross-origin. Göndermemek için boş bırakın.",
      "Strict-Transport-Security (HSTS)": "Strict-Transport-Security (HSTS)",
      "Sent on HTTPS responses only. Leave empty to omit.": "Yalnızca HTTPS yanıtlarında gönderilir. Göndermemek için boş bırakın.",
      "Content-Security-Policy": "Content-Security-Policy",
      "Optional CSP header value. Leave empty to omit.": "İsteğe bağlı CSP başlık değeri. Göndermemek için boş bırakın.",
      "Header value must not contain CR or LF characters.": "Başlık değeri CR veya LF karakteri içermemelidir.",
      "Additional upstreams (host:port)": "Ek upstream'ler (host:port)",
      "Optional backup/load-balanced targets, one host:port per line (round-robin with failover).": "İsteğe bağlı yedek/yük dengeleme hedefleri, satır başına bir host:port (round-robin + failover).",
      "Connect timeout (ms)": "Bağlantı zaman aşımı (ms)",
      "Default 5000 ms.": "Varsayılan 5000 ms.",
      "Read timeout (ms)": "Okuma zaman aşımı (ms)",
      "Default 30000 ms.": "Varsayılan 30000 ms.",
      "Write timeout (ms)": "Yazma zaman aşımı (ms)",
      "Health check interval (s)": "Sağlık kontrolü aralığı (sn)",
      "Optional TCP probe interval (defaults to 10s when multiple upstreams are set).": "İsteğe bağlı TCP kontrol aralığı (çoklu üst kaynakta varsayılan 10 sn).",
      "Additional upstream '{line}' must be in host:port format with port 1–65535.": "Ek üst kaynak '{line}' 1–65535 arası port ile host:port biçiminde olmalıdır.",
      "Timeout and health check values must be positive integers or left empty.": "Zaman aşımı ve sağlık kontrolü değerleri pozitif tam sayı olmalı veya boş bırakılmalıdır.",
      "GeoIP country filtering": "GeoIP ülke filtreleme",
      "Blocked countries (ISO-2)": "Engellenen ülkeler (ISO-2)",
      "Comma or newline separated 2-letter country codes to block with 403 (requires geoip.db_path in config.json).": "403 ile engellenecek 2 harfli ülke kodları (config.json içinde geoip.db_path gerektirir).",
      "Allowed countries (ISO-2)": "İzin verilen ülkeler (ISO-2)",
      "If set, ONLY these 2-letter country codes are allowed.": "Ayarlanırsa YALNIZCA bu 2 harfli ülke kodlarına izin verilir.",
      "Challenge countries (ISO-2)": "Doğrulama uygulanacak ülkeler (ISO-2)",
      "Serve JS Proof-of-Work challenge to these countries when JS Challenge is enabled.": "JS Challenge etkinse bu ülkelerden gelenlere tarayıcı doğrulaması göster.",
      "JS Challenge (Proof-of-Work)": "JS Challenge (İş Kanıtı)",
      "Enable stateless JS Challenge": "Stateless JS Challenge etkinleştir",
      "Require browsers to solve a lightweight SHA-256 Proof-of-Work challenge and receive an HMAC-signed cookie.": "Tarayıcıların hafif bir SHA-256 iş kanıtı çözüp HMAC imzalı çerez almasını ister.",
      "Difficulty (leading zero bits)": "Zorluk (başlangıç sıfır bit)",
      "8–24 bits (default 16). Higher values slow down bots more.": "8–24 bit (varsayılan 16). Yüksek değerler botları daha fazla yavaşlatır.",
      "Pass cookie TTL (seconds)": "Geçiş çerezi süresi (sn)",
      "60–86400 seconds (default 1800 = 30 min).": "60–86400 saniye (varsayılan 1800 = 30 dk).",
      "Challenge score threshold": "Doğrulama skor eşiği",
      "Optional WAF score that triggers JS Challenge before blocking. Leave empty to disable score trigger.": "Engellemeden önce JS Challenge tetikleyen isteğe bağlı WAF skoru. Kapatmak için boş bırakın.",
      "JS Challenge enabled": "JS Challenge etkin",
      "Require browser Proof-of-Work verification for all visitors to this host (when global JS Challenge is enabled).": "Bu host'taki tüm ziyaretçilerden tarayıcı iş kanıtı doğrulaması iste (genel JS Challenge etkinse).",
      "Country code '{code}' must be 2 ASCII letters (e.g. TR, US, DE).": "Ülke kodu '{code}' 2 ASCII harf olmalıdır (örn. TR, US, DE).",
      "Challenge difficulty must be an integer between 8 and 24.": "Challenge zorluğu 8 ile 24 arasında bir tam sayı olmalıdır.",
      "Challenge cookie TTL must be an integer between 60 and 86400.": "Challenge çerez süresi 60 ile 86400 arasında bir tam sayı olmalıdır.",
      "Challenge score threshold must be a positive integer or left empty.": "Challenge skor eşiği pozitif bir tam sayı olmalı veya boş bırakılmalıdır.",
      "Logs": "Loglar",
      "Telemetry": "Telemetri",
      "Traffic & security logs": "Trafik ve güvenlik logları",
      "Live WAF events, blocks, challenges and access logs.": "Canlı WAF olayları, engellemeler, doğrulamalar ve erişim logları.",
      "Total requests": "Toplam istek",
      "Blocked": "Engellenen",
      "Challenged": "Doğrulama istenen",
      "Monitored": "İzlenen",
      "All actions": "Tüm işlemler",
      "allow": "izin",
      "block": "engel",
      "monitor": "izle",
      "challenge": "doğrulama",
      "Filter by IP, host, path, rule…": "IP, host, yol veya kurala göre filtrele…",
      "Auto-refresh": "Otomatik yenile",
      "Clear logs": "Logları temizle",
      "Clear all stored traffic logs?": "Kayıtlı tüm trafik logları silinsin mi?",
      "Logs cleared.": "Loglar temizlendi.",
      "Load older": "Daha eski kayıtları yükle",
      "Time": "Zaman",
      "Action": "İşlem",
      "Client IP": "İstemci IP",
      "Host": "Host",
      "Request": "İstek",
      "Reason / Rules": "Neden / Kurallar",
      "Latency": "Gecikme",
      "No log entries match the current filters.": "Geçerli filtrelerle eşleşen log kaydı yok.",
      "Loading logs…": "Loglar yükleniyor…",
      "Failed to load logs.": "Loglar yüklenemedi.",
      "Failed to clear logs.": "Loglar temizlenemedi.",
      "Rule mode": "Kural modu",
      "Auto (built-in protections + custom rules)": "Otomatik (yerleşik korumalar + özel kurallar)",
      "Custom list only (ignore built-in rules)": "Sadece özel liste (yerleşik kuralları yoksay)",
      "Keep all built-in protections on and add your own rules, or switch to a custom-only list.": "Tüm yerleşik korumaları açık tutup kendi kurallarını ekle veya sadece kendi özel listeni kullan.",
      "Built-in protection categories": "Yerleşik koruma kategorileri",
      "SQL Injection (SQLi)": "Veritabanı saldırıları (SQLi)",
      "Cross-Site Scripting (XSS)": "Zararlı kod enjeksiyonu (XSS)",
      "Path Traversal / File Leak (LFI)": "Dosya / dizin sızıntısı (LFI)",
      "Command Execution (RCE)": "Komut çalıştırma (RCE)",
      "Scanner Bots": "Otomatik tarayıcı botlar",
      "Body inspection mode": "Gövde (POST/JSON) tarama modu",
      "Auto (scan form/JSON/text, skip uploads)": "Otomatik (form/JSON/metin tara, dosya yüklemelerini atla)",
      "Custom list (selected content types only)": "Özel liste (sadece seçilen içerik türleri)",
      "Off (do not inspect request bodies)": "Kapalı (istek gövdesini tarama)",
      "Excluded paths (one prefix per line)": "Taranmayacak adresler (satır başına bir ön ek)",
      "Paths starting with these prefixes skip body inspection (e.g. /upload).": "Bu ön ekle başlayan adreslerde gövde taraması atlanır (örn. /upload).",
      "Allowed content types (one per line)": "Taranacak içerik türleri (satır başına bir)",
      "Used only in Custom list mode (e.g. application/json, text/).": "Sadece Özel liste modunda kullanılır (örn. application/json, text/).",
      "No custom rules yet. Built-in protections stay active in Auto mode.": "Henüz özel kural yok. Otomatik modda yerleşik korumalar aktif kalır.",
      "No custom rules configured.": "Özel kural tanımlanmadı.",
      "Request header cleanup": "İstek başlığı (header) temizliği",
      "Enable upstream request header cleanup": "Backend'e giden istek başlıklarını temizle",
      "Strip spoofable and internal headers before forwarding requests to upstreams.": "İstekleri backend'e iletmeden önce sahte veya iç sistem başlıklarını siler.",
      "Strip spoofing & proxy headers": "Sahte IP ve proxy iz başlıklarını sil",
      "Removes X-Original-URL, X-Rewrite-URL, X-Forwarded-Prefix, Proxy, Via, and untrusted Forwarded / CF-Connecting-IP / True-Client-IP.": "X-Original-URL, X-Rewrite-URL, X-Forwarded-Prefix, Proxy, Via ve güvenilmeyen Forwarded / CF-Connecting-IP / True-Client-IP başlıklarını siler.",
      "Extra headers to strip (one per line)": "Silinecek ek başlıklar (satır başına bir tane)",
      "Custom internal headers to remove before reaching the backend (e.g. X-Internal-Auth).": "Backend'e ulaşmadan silinecek özel iç başlıklar (örn. X-Internal-Auth).",
      "Honeypot routing": "Honeypot (tuzak sunucu) yönlendirmesi",
      "Enable honeypot routing": "Honeypot yönlendirmesini etkinleştir",
      "Silently route suspicious or WAF-blocked traffic to an isolated decoy server instead of returning 403.": "Şüpheli veya WAF'a takılan istekleri 403 döndürmek yerine sessizce izole bir tuzak sunucuya yönlendirir.",
      "Honeypot scheme": "Honeypot protokolü",
      "Honeypot host": "Honeypot adresi",
      "Honeypot port": "Honeypot portu",
      "Route blocked WAF hits to honeypot": "WAF'ın engellediği istekleri honeypot'a yönlendir",
      "When enabled, WAF blocks are silently sent to the honeypot instead of returning 403.": "Açıkken WAF engelleri 403 dönmek yerine sessizce honeypot'a gönderilir.",
      "Honeypot score threshold": "Honeypot skor eşiği",
      "Optional WAF risk score that routes suspicious traffic to the honeypot before blocking.": "İsteği engellemeden önce honeypot'a yönlendirecek isteğe bağlı WAF risk skoru.",
      "Honeypot": "Honeypot",
      "honeypot": "honeypot",
      "Filter by IP, host, path, rule, request ID…": "IP, host, yol, kural veya Request ID filtrele…",
      "Path-based routing": "Path bazlı yönlendirme",
      "Add path route": "Path kuralı ekle",
      "No path routes configured. All traffic uses the default upstream.": "Path kuralı yok. Tüm trafik varsayılan backend'e gider.",
      "Route specific URL prefixes (e.g. /api, /static) to separate upstream pools. Longest prefix wins.": "Belirli URL ön eklerini (örn. /api, /static) ayrı backend havuzlarına yönlendirir. En uzun eşleşme kazanır.",
      "Path prefix": "Path ön eki",
      "Path route": "Path kuralı",
      "Backend TLS & mTLS": "Backend TLS ve mTLS",
      "Configure custom backend TLS / mTLS": "Özel backend TLS / mTLS yapılandır",
      "Override SNI, trust a custom backend CA, or present an mTLS client certificate to HTTPS upstreams.": "HTTPS backend'ler için özel SNI belirleyin, özel CA ekleyin veya mTLS istemci sertifikası sunun.",
      "Custom TLS SNI": "Özel TLS SNI",
      "Optional hostname sent during the HTTPS handshake with the backend.": "Backend ile HTTPS el sıkışmasında gönderilecek isteğe bağlı alan adı.",
      "Backend CA certificate (PEM)": "Backend CA sertifikası (PEM)",
      "Optional private CA bundle used to verify the backend certificate.": "Backend sertifikasını doğrulamak için isteğe bağlı özel CA sertifikası.",
      "mTLS client certificate (PEM)": "mTLS istemci sertifikası (PEM)",
      "mTLS client private key (PEM)": "mTLS istemci özel anahtarı (PEM)",
      "Leave empty to keep the saved private key.": "Kayıtlı özel anahtarı korumak için boş bırakın.",
      "Leave empty to keep saved value.": "Kayıtlı değeri korumak için boş bırakın.",
      "Clear saved webhook URL": "Kayıtlı webhook URL'sini sil",
      "Clear saved Telegram token": "Kayıtlı Telegram token'ını sil",
      "Saved": "Kayıtlı",
      "mTLS key saved": "mTLS anahtarı kayıtlı",
      "custom TLS": "özel TLS",
      "mTLS": "mTLS",
      "Path route prefix must start with '/'.": "Path ön eki '/' ile başlamalıdır.",
      "Path route upstream host is required.": "Path kuralı backend adresi zorunludur.",
      "Path route upstream port must be an integer between 1 and 65535.": "Path kuralı backend portu 1 ile 65535 arasında olmalıdır.",
      "Duplicate path route prefix.": "Aynı path ön eki birden fazla kez eklenemez.",
      "Honeypot host is required when honeypot routing is enabled.": "Honeypot etkinleştirildiğinde hedef adres zorunludur.",
      "Honeypot port must be an integer between 1 and 65535.": "Honeypot portu 1 ile 65535 arasında olmalıdır.",
      "Honeypot score threshold must be a positive integer or left empty.": "Honeypot skor eşiği pozitif tam sayı olmalı veya boş bırakılmalıdır.",
      "Invalid header name in request header cleanup list.": "İstek başlığı temizleme listesinde geçersiz header adı var.",
      "Both client certificate and private key are required for mTLS.": "mTLS için hem istemci sertifikası hem özel anahtar gereklidir.",
      "Customize WAF for this domain": "Bu domain için WAF ayarlarını özelleştir",
      "Override global WAF mode, threshold, categories, body inspection, or rules just for this domain.": "Sadece bu domain için global WAF modunu, eşik puanını, kategorileri, gövde taramasını veya kuralları değiştir.",
      "Inherit global setting": "Global ayarı kullan",
      "Override built-in categories for this domain": "Bu domain için yerleşik kategorileri özelleştir",
      "Domain custom rules": "Bu domain'e özel kurallar",
      "Excluded path '{path}' must start with '/'.": "Hariç tutulan adres '{path}' '/' ile başlamalıdır.",
      "Content type '{ct}' must not contain spaces.": "İçerik türü '{ct}' boşluk içermemelidir.",
      "Scheme": "Şema",
      "Auto (form/JSON/text, skip uploads)": "Otomatik (form/JSON/metin, yüklemeleri atla)",
      "log only": "sadece log",
      "redb + memory": "redb + bellek",
      "Configure custom backend TLS / mTLS for this path": "Bu path için özel backend TLS / mTLS yapılandır",
      "Override SNI, trust a custom backend CA, or present an mTLS client certificate to this path's pool.": "Bu path havuzu için SNI'ı değiştirin, özel backend CA'sına güvenin veya mTLS istemci sertifikası sunun.",
      "Response protection": "Yanıt koruması",
      "Enable response protection": "Yanıt korumasını etkinleştir",
      "Hide upstream 5xx error pages and inspect response bodies for sensitive data leaks.": "Üst kaynak 5xx hata sayfalarını gizle ve yanıt gövdelerini hassas veri sızıntıları için incele.",
      "Hide upstream 5xx errors": "Üst kaynak 5xx hatalarını gizle",
      "Show a sanitized rwaf error page instead of raw backend 5xx bodies.": "Ham backend 5xx gövdeleri yerine temizlenmiş bir rwaf hata sayfası göster.",
      "Mask sensitive data in response bodies": "Yanıt gövdelerindeki hassas verileri maskele",
      "Detect credit cards, API/private keys, stack traces and database errors; mask matches or only log them.": "Kredi kartlarını, API/özel anahtarları, stack trace'leri ve veritabanı hatalarını tespit et; eşleşmeleri maskele veya yalnızca logla.",
      "Response leak mode": "Yanıt sızıntısı modu",
      "Mask matches": "Eşleşmeleri maskele",
      "Monitor only (log)": "Yalnızca izle (log)",
      "Response inspection limit (bytes)": "Yanıt inceleme sınırı (bayt)",
      "Inspect at most this many response body bytes (1024–5242880).": "En fazla bu kadar yanıt gövdesi baytını incele (1024–5242880).",
      "Inspected response content types (one per line)": "İncelenecek yanıt içerik türleri (satır başına bir tane)",
      "Response body inspection is skipped for compressed responses.": "Sıkıştırılmış yanıtlarda gövde incelemesi atlanır.",
      "Response inspection limit must be between 1024 and 5242880 bytes.": "Yanıt inceleme sınırı 1024 ile 5242880 bayt arasında olmalıdır.",
      "Invalid content type in response inspection list.": "Yanıt inceleme listesinde geçersiz içerik türü.",
      "Optional health probe interval (defaults to 10s when multiple upstreams are set).": "İsteğe bağlı sağlık kontrolü aralığı (birden fazla üst kaynak varsa varsayılan 10 sn).",
      "HTTP health check path": "HTTP sağlık kontrolü yolu",
      "Optional HTTP GET probe path (for example /healthz). Leave empty to keep TCP-only probing.": "İsteğe bağlı HTTP GET kontrol yolu (örneğin /healthz). Yalnızca TCP kontrolü için boş bırakın.",
      "HTTP health check status": "HTTP sağlık kontrolü durumu",
      "Optional expected status code (default 200–399).": "İsteğe bağlı beklenen durum kodu (varsayılan 200–399).",
      "HTTP health check Host": "HTTP sağlık kontrolü Host",
      "Optional Host header override for the health probe.": "Sağlık kontrolü için isteğe bağlı Host başlığı geçersiz kılma.",
      "HTTP health check path must start with '/' and contain no spaces.": "HTTP sağlık kontrolü yolu '/' ile başlamalı ve boşluk içermemelidir.",
      "HTTP health check status must be between 100 and 599 or left empty.": "HTTP sağlık kontrolü durumu 100 ile 599 arasında olmalı veya boş bırakılmalıdır.",
      "HTTP health check Host header must not contain whitespace.": "HTTP sağlık kontrolü Host başlığı boşluk içermemelidir.",
      "Reason (e.g. waf)": "Neden (örn. waf)",
      "Export CSV": "CSV indir",
      "Export JSON": "JSON indir",
      "Top attacker IPs": "En çok saldıran IP'ler",
      "Top triggered rules": "En çok tetiklenen kurallar",
      "Top blocked paths": "En çok engellenen yollar",
      "Reason breakdown": "Neden dağılımı",
      "Traffic per minute (last 60 minutes)": "Dakika başına trafik (son 60 dakika)",
      "No data yet.": "Henüz veri yok.",
      "Block IP": "IP engelle",
      "Allow IP": "IP izin ver",
      "Exclude path": "Yolu hariç tut",
      "IP added to blacklist.": "IP kara listeye eklendi.",
      "IP added to allowlist.": "IP izin listesine eklendi.",
      "Path added to body inspection exclusions.": "Yol gövde taraması hariç tutulanlara eklendi.",
      "Failed to update settings.": "Ayarlar güncellenemedi.",
      "Blocked requests": "Engellenen istekler",
      "Monitored requests": "İzlenen istekler",
      "all traffic logged": "tüm trafik loglanır",
      "403 / 429 / 413": "403 / 429 / 413",
      "Security watch": "Güvenlik izleme",
      "Recent attacks": "Son saldırılar",
      "Open logs": "Logları aç",
      "No blocked requests logged yet.": "Henüz engellenen istek loglanmadı.",
      "Blocked attacks and WAF detections will appear here.": "Engellenen saldırılar ve WAF tespitleri burada görünür.",
      "Alerting": "Alarmlar",
      "Send webhook or Telegram notifications when blocks spike or watched reasons trigger.": "Blok artışlarında veya izlenen nedenler tetiklendiğinde webhook ya da Telegram bildirimi gönder.",
      "Enable alerting": "Alarmları etkinleştir",
      "Requires a webhook URL or a Telegram bot token and chat ID.": "Bir webhook URL'si ya da Telegram bot token'ı ve chat ID'si gerektirir.",
      "Webhook URL": "Webhook URL",
      "Optional HTTP(S) endpoint that receives alert JSON payloads.": "Alarm JSON gövdelerini alan isteğe bağlı HTTP(S) uç noktası.",
      "Telegram bot token": "Telegram bot token",
      "Optional Telegram bot token from BotFather.": "BotFather'dan alınan isteğe bağlı Telegram bot token'ı.",
      "Telegram chat ID": "Telegram chat ID",
      "Chat ID or @channel receiving Telegram alerts.": "Telegram alarmlarını alan chat ID veya @kanal.",
      "Block alert window (s)": "Blok alarm penceresi (sn)",
      "Observe blocked requests over this sliding window (5–3600s).": "Engellenen istekleri bu kayan pencerede izle (5–3600 sn).",
      "Block alert threshold": "Blok alarm eşiği",
      "Alert when blocked requests reach this count in the window.": "Pencerede engellenen istekler bu sayıya ulaşınca alarm ver.",
      "Alert cooldown (s)": "Alarm bekleme süresi (sn)",
      "Minimum seconds between repeat alerts (0–3600).": "Tekrarlanan alarmlar arasındaki minimum saniye (0–3600).",
      "Watched reasons (one per line)": "İzlenen nedenler (satır başına bir tane)",
      "Send an immediate alert when any listed log reason occurs (e.g. waf, blacklist, response_leak, upstream_5xx).": "Listelenen log nedenlerinden biri oluştuğunda hemen alarm gönder (örn. waf, blacklist, response_leak, upstream_5xx).",
      "Alert on new attacker IP": "Yeni saldırgan IP'sinde alarm ver",
      "Send an alert the first time a blocked request is seen from an IP.": "Bir IP'den ilk kez engellenen istek görüldüğünde alarm gönder.",
      "Send test alert": "Test alarmı gönder",
      "Recent alerts": "Son alarmlar",
      "Loading alerts…": "Alarmlar yükleniyor…",
      "No alerts sent yet.": "Henüz alarm gönderilmedi.",
      "Failed to load alert history.": "Alarm geçmişi yüklenemedi.",
      "sent: {channels}": "gönderildi: {channels}",
      "failed: {channels}": "başarısız: {channels}",
      "Test alert sent via {channels}.": "Test alarmı {channels} üzerinden gönderildi.",
      "Test alert sent.": "Test alarmı gönderildi.",
      "Test alert failed: {error}": "Test alarmı başarısız: {error}",
      "Test alert failed.": "Test alarmı başarısız.",
      "Sending…": "Gönderiliyor…",
      "Webhook URL must start with http:// or https:// and contain no whitespace.": "Webhook URL'si http:// veya https:// ile başlamalı ve boşluk içermemelidir.",
      "Both Telegram bot token and chat ID are required.": "Hem Telegram bot token'ı hem de chat ID gereklidir.",
      "Telegram bot token and chat ID must not contain whitespace.": "Telegram bot token'ı ve chat ID boşluk içermemelidir.",
      "Enable alerting requires a webhook URL or Telegram bot token and chat ID.": "Alarmları etkinleştirmek için webhook URL'si ya da Telegram bot token'ı ve chat ID'si gerekir.",
      "{label} must be an integer between {min} and {max}.": "{label} {min} ile {max} arasında bir tam sayı olmalıdır.",
      "Block alert window": "Blok alarm penceresi",
      "Alert cooldown": "Alarm bekleme süresi",
      "Invalid reason in watched reasons list.": "İzlenen nedenler listesinde geçersiz neden.",
      "Let's Encrypt / ACME": "Let's Encrypt / ACME",
      "Configure ACME HTTP-01 certificate issuance and renewal. Leave email empty to disable ACME; port 80 must be reachable from the internet.": "ACME HTTP-01 sertifika talebi ve yenilemesini yapılandır. ACME'yi devre dışı bırakmak için e-postayı boş bırakın; 80 portu internetten erişilebilir olmalıdır.",
      "ACME account email": "ACME hesap e-postası",
      "Required for Let's Encrypt issuance and renewal notifications.": "Let's Encrypt sertifika talebi ve yenileme bildirimleri için gereklidir.",
      "ACME directory URL": "ACME dizin URL'si",
      "Leave empty for Let's Encrypt production; use the staging directory for testing.": "Let's Encrypt production için boş bırakın; test için staging dizinini kullanın.",
      "ACME email must be a valid email address.": "ACME e-postası geçerli bir e-posta adresi olmalıdır.",
      "ACME directory URL must start with http:// or https:// and contain no whitespace.": "ACME dizin URL'si http:// veya https:// ile başlamalı ve boşluk içermemelidir.",
      "ACME email is required when a directory URL is set.": "Bir dizin URL'si ayarlandığında ACME e-postası gereklidir.",
      "Saves the host and requests a Let's Encrypt (ACME HTTP-01) certificate for the domains above. Requires ACME email configured in Settings and port 80 reachable from the internet. An existing matching ACME certificate is reused.": "Host'u kaydeder ve yukarıdaki alan adları için bir Let's Encrypt (ACME HTTP-01) sertifikası ister. Ayarlar bölümünde ACME e-postası yapılandırılmış olmasını ve internetten 80 portuna erişilebilirliği gerektirir. Eşleşen mevcut bir ACME sertifikası yeniden kullanılır.",
      "Skip backend TLS verification (insecure)": "Backend TLS doğrulamasını atla (güvensiz)",
      "Disables backend certificate and hostname checks. Prefer Backend CA when possible.": "Backend sertifika ve hostname kontrollerini devre dışı bırakır. Mümkünse Backend CA kullanın.",
      "Total": "Toplam",
      "Chart legend": "Grafik açıklaması",
      "IP feeds": "IP akışları",
      "Add IP feed": "IP akışı ekle",
      "No IP feeds configured.": "Yapılandırılmış IP akışı yok.",
      "Periodic IP/CIDR blocklists fetched in the background. The allowlist always overrides feed entries.": "Arka planda periyodik olarak çekilen IP/CIDR engel listeleri. İzin listesi akış kayıtlarını her zaman ezer.",
      "Name": "Ad",
      "Feed name": "Akış adı",
      "Feed URL": "Akış URL'si",
      "Format": "Biçim",
      "Refresh (hours)": "Yenileme (saat)",
      "Enabled": "Etkin",
      "Refresh now": "Şimdi yenile",
      "Refreshing…": "Yenileniyor…",
      "Spamhaus DROP": "Spamhaus DROP",
      "Plain IP/CIDR list": "Düz IP/CIDR listesi",
      "Save settings before refreshing this feed.": "Bu akışı yenilemeden önce ayarları kaydedin.",
      "IP feed refresh completed.": "IP akışı yenilemesi tamamlandı.",
      "Failed to refresh IP feed.": "IP akışı yenilenemedi.",
      "{count} entries": "{count} kayıt",
      "Last success": "Son başarı",
      "Active": "Etkin",
      "Not active yet": "Henüz etkin değil",
      "IP feed name is required.": "IP akışı adı zorunludur.",
      "IP feed URL must start with http:// or https:// and contain no whitespace.": "IP akışı URL'si http:// veya https:// ile başlamalı ve boşluk içermemelidir.",
      "IP feed refresh hours must be an integer between 1 and 168.": "IP akışı yenileme saati 1 ile 168 arasında bir tam sayı olmalıdır.",
      "Syslog": "Syslog",
      "Forward application and request logs to an external syslog server in addition to existing stdout/file logs, admin logs, and exports.": "Uygulama ve istek loglarını mevcut stdout/dosya logları, yönetici logları ve dışa aktarmalara ek olarak harici bir syslog sunucusuna ilet.",
      "Enable syslog": "Syslog'u etkinleştir",
      "Syslog is optional; existing logging remains active.": "Syslog isteğe bağlıdır; mevcut loglama etkin kalır.",
      "Syslog host": "Syslog sunucusu",
      "Hostname or IP of the syslog server.": "Syslog sunucusunun hostname veya IP adresi.",
      "Syslog port": "Syslog portu",
      "UDP/TCP port (514 is standard).": "UDP/TCP portu (514 standarttır).",
      "Syslog protocol": "Syslog protokolü",
      "UDP datagrams, TCP lines, or TLS over TCP.": "UDP datagramları, TCP satırları veya TCP üzerinden TLS.",
      "Syslog format": "Syslog biçimi",
      "RFC5424 header with JSON message, or raw JSON line.": "JSON mesajlı RFC5424 başlığı veya ham JSON satırı.",
      "RFC5424 (JSON message)": "RFC5424 (JSON mesaj)",
      "Raw JSON line": "Ham JSON satırı",
      "Syslog facility": "Syslog facility",
      "Syslog facility used in the PRI value.": "PRI değerinde kullanılan syslog facility.",
      "Syslog app name": "Syslog uygulama adı",
      "APP-NAME value in the syslog header.": "Syslog başlığındaki APP-NAME değeri.",
      "Send application logs": "Uygulama loglarını gönder",
      "Mirror structured tracing logs to syslog.": "Yapılandırılmış tracing loglarını syslog'a yansıt.",
      "Send request logs": "İstek loglarını gönder",
      "Send structured access/request log entries to syslog.": "Yapılandırılmış erişim/istek log kayıtlarını syslog'a gönder.",
      "Skip TLS certificate verification (insecure)": "TLS sertifika doğrulamasını atla (güvensiz)",
      "Only for self-signed syslog TLS endpoints. Prefer a trusted certificate.": "Yalnızca self-signed syslog TLS uç noktaları için. Güvenilir bir sertifika tercih edin.",
      "Syslog host must be a non-empty hostname or IP without whitespace.": "Syslog sunucusu boşluk içermeyen boş olmayan bir hostname veya IP olmalıdır.",
      "Syslog port must be an integer between 1 and 65535.": "Syslog portu 1 ile 65535 arasında bir tam sayı olmalıdır.",
      "Syslog app name must be 1-48 ASCII letters, digits, '.', '_' or '-'.": "Syslog uygulama adı 1-48 ASCII harf, rakam, '.', '_' veya '-' olmalıdır.",
      "ICAP": "ICAP",
      "Send requests/responses to an external ICAP server (REQMOD/RESPMOD) for content inspection. The built-in ICAP server listener is enabled with the bootstrap config.json icap.listen option.": "İçerik incelemesi için istekleri/yanıtları harici bir ICAP sunucusuna (REQMOD/RESPMOD) gönder. Yerleşik ICAP sunucu dinleyicisi bootstrap config.json icap.listen seçeneğiyle etkinleştirilir.",
      "Enable ICAP client": "ICAP istemcisini etkinleştir",
      "Optional; existing local WAF and response inspection stay active.": "İsteğe bağlıdır; mevcut yerel WAF ve yanıt incelemesi etkin kalır.",
      "ICAP server host": "ICAP sunucusu",
      "Hostname or IP of the ICAP server.": "ICAP sunucusunun hostname veya IP adresi.",
      "ICAP server port": "ICAP sunucu portu",
      "ICAP TCP port (1344 is standard).": "ICAP TCP portu (1344 standarttır).",
      "ICAP timeout (ms)": "ICAP zaman aşımı (ms)",
      "Request timeout in milliseconds (100–60000).": "Milisaniye cinsinden istek zaman aşımı (100–60000).",
      "REQMOD service path": "REQMOD servis yolu",
      "ICAP URI path used for request modification.": "İstek değiştirme için kullanılan ICAP URI yolu.",
      "RESPMOD service path": "RESPMOD servis yolu",
      "ICAP URI path used for response modification.": "Yanıt değiştirme için kullanılan ICAP URI yolu.",
      "Max ICAP body (bytes)": "Maks. ICAP gövdesi (bayt)",
      "Bodies larger than this are not sent to ICAP (1024–67108864).": "Bu değerden büyük gövdeler ICAP'a gönderilmez (1024–67108864).",
      "REQMOD (request inspection)": "REQMOD (istek incelemesi)",
      "Inspect requests through the ICAP server before forwarding.": "İstekleri iletmeden önce ICAP sunucusu üzerinden incele.",
      "RESPMOD (response inspection)": "RESPMOD (yanıt incelemesi)",
      "Inspect response bodies through the ICAP server.": "Yanıt gövdelerini ICAP sunucusu üzerinden incele.",
      "Fail open on ICAP errors": "ICAP hatalarında devam et (fail-open)",
      "If ICAP is unreachable/errors, continue normally instead of returning 503.": "ICAP erişilemezse veya hata verirse 503 döndürmek yerine normal devam et.",
      "ICAP host must be a non-empty hostname or IP without whitespace.": "ICAP sunucusu boşluk içermeyen boş olmayan bir hostname veya IP olmalıdır.",
      "ICAP port must be an integer between 1 and 65535.": "ICAP portu 1 ile 65535 arasında bir tam sayı olmalıdır.",
      "ICAP timeout must be an integer between 100 and 60000 ms.": "ICAP zaman aşımı 100 ile 60000 ms arasında bir tam sayı olmalıdır.",
      "ICAP max body must be between 1024 and 67108864 bytes.": "ICAP maks. gövde 1024 ile 67108864 bayt arasında olmalıdır.",
      "REQMOD service path must start with '/' and contain no whitespace.": "REQMOD servis yolu '/' ile başlamalı ve boşluk içermemelidir.",
      "RESPMOD service path must start with '/' and contain no whitespace.": "RESPMOD servis yolu '/' ile başlamalı ve boşluk içermemelidir.",
      "Load Balancing": "Yük Dengeleme",
      "Health Checks": "Sağlık Kontrolleri",
      "Connection Pooling": "Bağlantı Havuzu",
      "Rate Limiting": "Hız Sınırlama",
      "Traffic": "Trafik",
      "Inspect upstream pools and edit round-robin/failover targets and pool timeouts per host.": "Upstream havuzlarını inceleyin; host başına round-robin/failover hedeflerini ve havuz zaman aşımlarını düzenleyin.",
      "Loading load balancing…": "Yük dengeleme yükleniyor…",
      "Failed to load load balancing.": "Yük dengeleme yüklenemedi.",
      "Upstream pools": "Upstream havuzları",
      "Add a proxy host first, then configure its upstream pool here.": "Önce bir proxy host ekleyin, ardından upstream havuzunu buradan yapılandırın.",
      "Pool": "Havuz",
      "Algorithm": "Algoritma",
      "Upstreams / health": "Upstream'ler / sağlık",
      "default": "varsayılan",
      "round-robin + failover": "round-robin + failover",
      "Edit pool": "Havuzu düzenle",
      "↳ path route": "↳ path kuralı",
      "Edit in Proxy Hosts": "Proxy Hosts içinde düzenle",
      "Edit upstream pool": "Upstream havuzunu düzenle",
      "Requests use round-robin over healthy upstreams with failover to the next untried endpoint.": "İstekler sağlıklı upstream'ler üzerinde round-robin ile dağıtılır ve denenmemiş sonraki uç noktaya failover yapılır.",
      "Primary upstream": "Birincil upstream",
      "One target per line; leave empty to use only the primary upstream.": "Satır başına bir hedef; yalnızca birincil upstream için boş bırakın.",
      "Load balancing settings saved.": "Yük dengeleme ayarları kaydedildi.",
      "Failed to save load balancing settings.": "Yük dengeleme ayarları kaydedilemedi.",
      "Save pool": "Havuzu kaydet",
      "View live upstream health and configure TCP/HTTP health probes per host.": "Canlı upstream sağlığını görün ve host başına TCP/HTTP sağlık kontrollerini yapılandırın.",
      "Loading health checks…": "Sağlık kontrolleri yükleniyor…",
      "Failed to load health checks.": "Sağlık kontrolleri yüklenemedi.",
      "Health checks": "Sağlık kontrolleri",
      "Interval": "Aralık",
      "Probe": "Kontrol",
      "Endpoint health": "Uç nokta sağlığı",
      "TCP connect": "TCP bağlantısı",
      "Edit checks": "Kontrolleri düzenle",
      "Edit health checks": "Sağlık kontrollerini düzenle",
      "Positive integer seconds, or empty to disable.": "Pozitif tam sayı saniye veya kapatmak için boş.",
      "Leave interval empty to disable active probing (multi-upstream hosts default to 10s). Leave HTTP path empty for TCP connect probes.": "Aktif kontrolü kapatmak için aralığı boş bırakın (çoklu upstream host'larında varsayılan 10 sn). TCP bağlantı kontrolü için HTTP yolunu boş bırakın.",
      "HTTP GET path, e.g. /healthz.": "HTTP GET yolu, örn. /healthz.",
      "Expected status": "Beklenen durum kodu",
      "Optional single HTTP status code (100–599).": "İsteğe bağlı tek HTTP durum kodu (100–599).",
      "Host header": "Host başlığı",
      "Optional Host override for the probe.": "Kontrol için isteğe bağlı Host başlığı.",
      "Health check interval must be a positive integer or left empty.": "Sağlık kontrolü aralığı pozitif bir tam sayı olmalı veya boş bırakılmalıdır.",
      "Expected status must be between 100 and 599 or left empty.": "Beklenen durum kodu 100 ile 599 arasında olmalı veya boş bırakılmalıdır.",
      "Host header must not contain whitespace.": "Host başlığı boşluk içermemelidir.",
      "Health check settings saved.": "Sağlık kontrolü ayarları kaydedildi.",
      "Failed to save health check settings.": "Sağlık kontrolü ayarları kaydedilemedi.",
      "Save health checks": "Sağlık kontrollerini kaydet",
      "Tune Pingora's built-in upstream connection reuse and TCP keepalive settings.": "Pingora'nın yerleşik upstream bağlantı yeniden kullanımı ve TCP keepalive ayarlarını düzenleyin.",
      "Loading connection pool settings…": "Bağlantı havuzu ayarları yükleniyor…",
      "Failed to load connection pool settings.": "Bağlantı havuzu ayarları yüklenemedi.",
      "Upstream connection pool": "Upstream bağlantı havuzu",
      "Pingora automatically pools and reuses upstream HTTP connections. Empty fields keep Pingora defaults; these values apply globally to upstream peers.": "Pingora upstream HTTP bağlantılarını otomatik olarak havuzlar ve yeniden kullanır. Boş alanlar Pingora varsayılanlarını korur; bu değerler tüm upstream bağlantılarına uygulanır.",
      "Pool idle timeout (s)": "Havuz boşta kalma zaman aşımı (sn)",
      "Seconds an idle upstream connection stays in the reuse pool before closing (empty = Pingora default).": "Boşta kalan upstream bağlantısının kapanmadan önce yeniden kullanım havuzunda kalacağı saniye (boş = Pingora varsayılanı).",
      "TCP keepalive idle (s)": "TCP keepalive boşta (sn)",
      "Enable TCP keepalive after this idle time (empty disables keepalive).": "Bu boşta kalma süresinden sonra TCP keepalive'ı etkinleştir (boş bırakılırsa kapalı).",
      "TCP keepalive interval (s)": "TCP keepalive aralığı (sn)",
      "Seconds between keepalive probes (defaults to idle time).": "Keepalive probları arasındaki saniye (varsayılan boşta kalma süresi).",
      "TCP keepalive count": "TCP keepalive sayısı",
      "Probes before closing (default 3).": "Kapatmadan önceki prob sayısı (varsayılan 3).",
      "Save pool settings": "Havuz ayarlarını kaydet",
      "{label} must be an integer between 1 and {max}, or empty.": "{label} 1 ile {max} arasında bir tam sayı olmalı veya boş bırakılmalıdır.",
      "Connection pool settings saved.": "Bağlantı havuzu ayarları kaydedildi.",
      "Failed to save connection pool settings.": "Bağlantı havuzu ayarları kaydedilemedi.",
      "TCP keepalive idle must be set when interval is configured.": "Aralık yapılandırıldığında TCP keepalive boşta süresi girilmelidir.",
      "Configure fast per-client-IP and per-path rate limits. IP allowlist/blocklist stays in Settings.": "Hızlı istemci IP başına ve yol başına hız sınırlarını yapılandırın. IP izin/kara listesi Ayarlar'da kalır.",
      "Loading rate limiting settings…": "Hız sınırlama ayarları yükleniyor…",
      "Failed to load rate limiting settings.": "Hız sınırlama ayarları yüklenemedi.",
      "Rate limiting": "Hız sınırlama",
      "GCRA rate limiting runs before WAF/upstream using fixed memory. Allowlisted IPs bypass all limits.": "GCRA hız sınırlama WAF/upstream öncesi sabit bellekle çalışır. İzin listesindeki IP'ler tüm sınırları atlar.",
      "Per client IP": "İstemci IP başına",
      "Sustained limit for one client IP.": "Bir istemci IP için sürdürülebilir sınır.",
      "Allowed short burst; empty = same as RPS.": "İzin verilen kısa burst; boş = RPS ile aynı.",
      "Per path / per URI": "Yol / URI başına",
      "Limit keyed by client IP + host + path; empty disables.": "İstemci IP + host + yol anahtarlı sınır; boş = kapalı.",
      "Burst for per-URI limit; empty = same as per-URI RPS.": "URI başına sınır burst'ı; boş = URI RPS ile aynı.",
      "Save rate limits": "Hız sınırlarını kaydet",
      "Rate limit settings saved.": "Hız sınırlama ayarları kaydedildi.",
      "Failed to save rate limits.": "Hız sınırları kaydedilemedi.",
      "WAF rule engine, IP access control, TLS, integrations and security settings. Changes apply live.": "WAF kural motoru, IP erişim kontrolü, TLS, entegrasyonlar ve güvenlik ayarları. Değişiklikler canlı uygulanır.",
      "Weight for upstream '{line}' must be an integer between 1 and 1000.": "'{line}' upstream ağırlığı 1 ile 1000 arasında bir tam sayı olmalıdır.",
      "Additional upstream '{line}' must be in host:port format with port 1–65535 (optional @weight).": "Ek upstream '{line}' host:port biçiminde olmalıdır (port 1–65535, isteğe bağlı @weight).",
      "Additional upstreams (host:port@weight)": "Ek upstream'ler (host:port@weight)",
      "Comma separated host:port or host:port@weight (weight 1–1000).": "Virgülle ayrılmış host:port veya host:port@weight (ağırlık 1–1000).",
      "Weight": "Ağırlık",
      "Primary upstream weight (1–1000).": "Birincil upstream ağırlığı (1–1000).",
      "Path route upstream weight must be an integer between 1 and 1000.": "Path kuralı upstream ağırlığı 1 ile 1000 arasında bir tam sayı olmalıdır.",
      "Requests use smooth weighted round-robin over healthy upstreams with failover to the next untried endpoint.": "İstekler sağlıklı upstream'ler üzerinde smooth ağırlıklı round-robin ile dağıtılır ve denenmemiş sonraki uç noktaya failover yapılır.",
      "Primary weight": "Birincil ağırlık",
      "Integer 1–1000 (default 1).": "1–1000 arası tam sayı (varsayılan 1).",
      "One target per line: host:port or host:port@weight (weight 1–1000).": "Satır başına bir hedef: host:port veya host:port@weight (ağırlık 1–1000).",
      "Primary weight must be an integer between 1 and 1000.": "Birincil ağırlık 1 ile 1000 arasında bir tam sayı olmalıdır.",
      "weighted round-robin + failover": "ağırlıklı round-robin + failover",
      "Trap paths (one per line)": "Tuzak yolları (satır başına bir)",
      "Paths that are immediately routed to the honeypot when requested (for example /.env or /.git/config).": "İstendiğinde hemen honeypot'a yönlendirilen yollar (ör. /.env veya /.git/config).",
      "Automatically blacklist honeypot hits": "Honeypot isabetlerini otomatik kara listeye al",
      "Adds the client IP to an in-memory ban list when it triggers the honeypot.": "Honeypot'u tetikleyen istemci IP'sini bellekteki yasak listesine ekler.",
      "Blacklist TTL (seconds)": "Kara liste TTL (saniye)",
      "Leave empty for a permanent ban until restart (1–2592000 seconds when set).": "Kalıcı yasak (yeniden başlatmaya kadar) için boş bırakın (doluysa 1–2592000 saniye).",
      "Honeypot trap paths must be at most 64 entries.": "Honeypot tuzak yolu en fazla 64 kayıt olabilir.",
      "Honeypot trap path '{line}' must start with '/' and contain no whitespace, query, or fragment.": "Honeypot tuzak yolu '{line}' '/' ile başlamalı; boşluk, sorgu veya parça içermemelidir.",
      "Honeypot blacklist TTL must be an integer between 1 and 2592000 seconds or left empty.": "Honeypot kara liste TTL değeri 1 ile 2592000 arasında bir tam sayı olmalı veya boş bırakılmalıdır.",
      "Paranoia level": "Paranoya seviyesi",
      "Higher levels enable stricter imported CRS rules (1–4).": "Yüksek seviyeler daha sıkı içe aktarılmış CRS kurallarını etkinleştirir (1–4).",
      "Paranoia level must be an integer between 1 and 4.": "Paranoya seviyesi 1 ile 4 arasında bir tam sayı olmalıdır.",
      "Rule row {row}: paranoia level must be between 1 and 4.": "Kural satırı {row}: paranoya seviyesi 1 ile 4 arasında olmalıdır.",
      "PL": "PL",
      "Transforms": "Dönüşümler",
      "Import OWASP CRS rules": "OWASP CRS kurallarını içe aktar",
      "CRS SecRule content": "CRS SecRule içeriği",
      "Paste ModSecurity/CRS SecRule lines to import. Chained rules, @detectSQLi/@detectXSS, and unsupported variables are reported as skipped.": "İçe aktarmak için ModSecurity/CRS SecRule satırlarını yapıştırın. Zincirli kurallar, @detectSQLi/@detectXSS ve desteklenmeyen değişkenler atlananlar olarak raporlanır.",
      "Import CRS rules": "CRS kurallarını içe aktar",
      "Importing…": "İçe aktarılıyor…",
      "Paste CRS SecRule lines to import.": "İçe aktarmak için CRS SecRule satırlarını yapıştırın.",
      "Failed to import CRS rules.": "CRS kuralları içe aktarılamadı.",
      "Imported {added} rules ({skipped} lines skipped{dupes}). Review and save settings to apply.": "{added} kural içe aktarıldı ({skipped} satır atlandı{dupes}). İnceleyip uygulamak için ayarları kaydedin.",
      "Upstream HTTP/2 (gRPC/h2c)": "Upstream HTTP/2 (gRPC/h2c)",
      "Use HTTP/2 to the upstream pool (strict h2 for gRPC; TLS uses ALPN h2).": "Upstream havuzuna HTTP/2 kullanır (gRPC için katı h2; TLS ALPN h2 kullanır).",
      "Route suspicious or WAF-blocked traffic to an external decoy or the built-in honeypot server.": "Şüpheli veya WAF tarafından engellenen trafiği harici bir decoy'a ya da gömülü honeypot sunucusuna yönlendirin.",
      "Built-in honeypot server": "Gömülü honeypot sunucusu",
      "Honeypot settings saved.": "Honeypot ayarları kaydedildi.",
      "Failed to save honeypot settings.": "Honeypot ayarları kaydedilemedi.",
      "Failed to load honeypot settings.": "Honeypot ayarları yüklenemedi.",
      "Loading honeypot…": "Honeypot yükleniyor…",
      "Server status": "Sunucu durumu",
      "Running": "Çalışıyor",
      "Stopped": "Durduruldu",
      "Error": "Hata",
      "Listen": "Dinleme adresi",
      "Hits": "İsabet",
      "Last hit": "Son isabet",
      "Never": "Hiç",
      "Refresh status": "Durumu yenile",
      "Honeypot target": "Honeypot hedefi",
      "Use built-in decoy server as honeypot target": "Honeypot hedefi olarak gömülü decoy sunucusunu kullan",
      "Route honeypot traffic to the embedded decoy listener instead of an external server.": "Honeypot trafiğini harici sunucu yerine gömülü decoy dinleyicisine yönlendirir.",
      "Run built-in honeypot server": "Gömülü honeypot sunucusunu çalıştır",
      "Start/stop the built-in decoy listener. Changes apply live when settings are saved.": "Gömülü decoy dinleyicisini başlat/durdur. Değişiklikler ayarlar kaydedilince canlı uygulanır.",
      "Bind address IP:port. Prefer 127.0.0.1; use 0.0.0.0 only behind a firewall.": "Bağlanma adresi IP:port. 127.0.0.1 tercih edin; 0.0.0.0 yalnızca güvenlik duvarı arkasında kullanın.",
      "Listen address": "Dinleme adresi",
      "Listen address must be in IP:port format (e.g. 127.0.0.1:9999).": "Dinleme adresi IP:port biçiminde olmalıdır (ör. 127.0.0.1:9999).",
      "Built-in decoy target requires the built-in honeypot server to be enabled.": "Gömülü decoy hedefi için gömülü honeypot sunucusu etkin olmalıdır.",
      "External decoy target": "Harici decoy hedefi",
      "Save honeypot settings": "Honeypot ayarlarını kaydet",
      "Failed to load honeypot status.": "Honeypot durumu yüklenemedi.",
      "Host type": "Ana bilgisayar türü",
      "Reverse proxy": "Ters proxy",
      "HTTP redirect": "HTTP yönlendirme",
      "404 Not Found": "404 Bulunamadı",
      "Choose whether this host proxies to an upstream, issues an HTTP redirect, or returns 404.": "Bu alan adının bir upstream'e yönlendirileceğini, HTTP yönlendirme yapacağını veya 404 döndüreceğini seçin.",
      "Force HTTPS redirect": "HTTPS yönlendirmesini zorla",
      "Redirect plain HTTP requests to HTTPS using the configured redirect status.": "Düz HTTP isteklerini yapılandırılmış durum koduyla HTTPS'ye yönlendirir.",
      "Redirect target URL": "Yönlendirme hedef URL'si",
      "Destination starting with http:// or https://.": "http:// veya https:// ile başlayan hedef adres.",
      "Redirect status": "Yönlendirme durum kodu",
      "301 Moved Permanently": "301 Kalıcı Olarak Taşındı",
      "302 Found (temporary)": "302 Bulundu (geçici)",
      "307 Temporary Redirect": "307 Geçici Yönlendirme",
      "308 Permanent Redirect": "308 Kalıcı Yönlendirme",
      "Preserve request path and query string": "İstek yolunu ve sorgu dizesini koru",
      "Append the original path and query string to the redirect target URL.": "Orijinal yolu ve sorgu dizesini yönlendirme hedef URL'sine ekler.",
      "Upstream Host header": "Upstream Host başlığı",
      "Optional override sent to the upstream. Use $upstream to forward the selected backend host:port.": "Upstream'e gönderilen isteğe bağlı geçersiz kılma. Seçilen backend host:port için $upstream kullanın.",
      "Load balancing algorithm": "Yük dengeleme algoritması",
      "Weighted round-robin": "Ağırlıklı round-robin",
      "Least connections": "En az bağlantı",
      "IP hash (sticky)": "IP hash (yapışkan)",
      "Passive max fails": "Pasif maks. hata",
      "Eject an endpoint after consecutive 502/503/504 responses (leave empty to disable).": "Ardışık 502/503/504 yanıtlarından sonra uç noktayı devre dışı bırak (devre dışı için boş bırakın).",
      "Passive fail timeout (s)": "Pasif hata zaman aşımı (sn)",
      "Seconds before an ejected endpoint is tried again (default 30).": "Devre dışı bırakılan uç noktanın yeniden deneneceği saniye (varsayılan 30).",
      "Additional upstreams (host:port@weight, one per line)": "Ek upstream'ler (host:port@ağırlık, her satırda bir)",
      "Optional failover/load-balanced backend targets (weight 1–1000).": "İsteğe bağlı yedek/yük dengeli backend hedefleri (ağırlık 1–1000).",
      "Health check interval (s)": "Sağlık kontrolü aralığı (sn)",
      "HTTP health check path": "HTTP sağlık kontrolü yolu",
      "HTTP health check status": "HTTP sağlık kontrolü durumu",
      "HTTP health check Host header": "HTTP sağlık kontrolü Host başlığı",
      "Upstream pool & health checks": "Upstream havuzu ve sağlık kontrolleri",
      "Strip matched prefix": "Eşleşen öneki kaldır",
      "Remove the matched path prefix before forwarding to the upstream.": "Upstream'e iletmeden önce eşleşen yol önekini kaldırır.",
      "Rewrite prefix": "Öneki yeniden yaz",
      "Optional prefix prepended to the forwarded path (e.g. /v2). Enable 'Strip matched prefix' to replace the matched prefix.": "İletilen yolun başına eklenen isteğe bağlı önek (ör. /v2). Eşleşen öneki değiştirmek için 'Eşleşen öneki kaldır' seçeneğini etkinleştirin.",
      "Configure custom request & response headers": "Özel istek ve yanıt başlıklarını yapılandır",
      "Add or remove headers forwarded to the backend or returned to the client.": "Backend'e iletilen veya istemciye döndürülen başlıkları ekleyin veya kaldırın.",
      "Set request headers (Name: Value, one per line)": "İstek başlıklarını ayarla (Ad: Değer, her satırda bir)",
      "Remove request headers (one name per line)": "İstek başlıklarını kaldır (her satırda bir ad)",
      "Set response headers (Name: Value, one per line)": "Yanıt başlıklarını ayarla (Ad: Değer, her satırda bir)",
      "Remove response headers (one name per line)": "Yanıt başlıklarını kaldır (her satırda bir ad)",
      "Enable CORS": "CORS etkinleştir",
      "Handle CORS headers and OPTIONS preflight requests for this host.": "Bu alan adı için CORS başlıklarını ve OPTIONS ön kontrol isteklerini yönetin.",
      "Allowed origins (one per line)": "İzin verilen kaynaklar (her satırda bir)",
      "Use exact origins like https://app.example.com or * (without credentials).": "https://app.example.com gibi tam kaynaklar veya * kullanın (kimlik bilgileri olmadan).",
      "Allowed methods": "İzin verilen yöntemler",
      "Allowed headers (comma or newline separated)": "İzin verilen başlıklar (virgül veya satır sonu ile ayrılmış)",
      "Expose headers (comma or newline separated)": "Dışa aktarılan başlıklar (virgül veya satır sonu ile ayrılmış)",
      "Allow credentials": "Kimlik bilgilerine izin ver",
      "Cannot be combined with * in allowed origins.": "İzin verilen kaynaklarda * ile birlikte kullanılamaz.",
      "Preflight max age (s)": "Ön kontrol önbellek süresi (sn)",
      "Redirect target URL must start with http:// or https:// and contain no whitespace.": "Yönlendirme hedef URL'si http:// veya https:// ile başlamalı ve boşluk içermemelidir.",
      "Upstream Host header must not contain whitespace.": "Upstream Host başlığı boşluk içermemelidir.",
      "Path route rewrite prefix must start with '/' and contain no whitespace, '?' or '#'.": "Yol rotası yeniden yazma öneki '/' ile başlamalı ve boşluk, '?' veya '#' içermemelidir.",
      "Enter at least one allowed CORS origin.": "En az bir izin verilen CORS kaynağı girin.",
      "CORS allow credentials cannot be combined with wildcard '*' origin.": "CORS kimlik bilgilerine izin verme '*' kaynağı ile birlikte kullanılamaz.",
      "CORS preflight max age must be a non-negative integer or left empty.": "CORS ön kontrol önbellek süresi negatif olmayan bir tam sayı olmalı veya boş bırakılmalıdır.",
      "Header rule must be in 'Name: Value' format.": "Başlık kuralı 'Ad: Değer' biçiminde olmalıdır.",
      "Invalid header name.": "Geçersiz başlık adı.",
      "Response compression": "Yanıt sıkıştırma",
      "Enable on-the-fly response compression": "Anlık yanıt sıkıştırmayı etkinleştir",
      "Compress matching response bodies with Brotli or Gzip based on Accept-Encoding.": "Eşleşen yanıt gövdelerini Accept-Encoding'e göre Brotli veya Gzip ile sıkıştırır.",
      "Enable Gzip": "Gzip etkinleştir",
      "Enable Brotli": "Brotli etkinleştir",
      "Minimum response size (bytes)": "Minimum yanıt boyutu (bayt)",
      "Responses smaller than this threshold are sent uncompressed (default 1024).": "Bu eşiğin altındaki yanıtlar sıkıştırılmadan gönderilir (varsayılan 1024).",
      "Compressible content types (one per line)": "Sıkıştırılabilir içerik türleri (her satırda bir)",
      "Prefixes like text/ or exact media types like application/json.": "text/ gibi önekler veya application/json gibi tam medya türleri.",
      "Compression minimum size must be a non-negative integer.": "Sıkıştırma minimum boyutu negatif olmayan bir tam sayı olmalıdır.",
      "Invalid content type in compression list.": "Sıkıştırma listesinde geçersiz içerik türü.",
      "Redirect": "Yönlendirme",
      "404": "404",
      "SSRF Protection": "SSRF Koruması",
      "XML External Entity (XXE)": "XML Harici Varlık (XXE)",
      "Template Injection (SSTI)": "Şablon Enjeksiyonu (SSTI)",
      "JNDI / Log4Shell": "JNDI / Log4Shell",
      "NoSQL Injection": "NoSQL Enjeksiyonu",
      "Protocol Anomalies": "Protokol Anomalileri",
      "Inspect multipart/form-data fields & filenames (skips binary uploads)": "multipart/form-data alanlarını ve dosya adlarını incele (ikili yüklemeleri atlar)",
      "Scans form field names, values, and filenames while skipping binary file payloads.": "İkili dosya içeriklerini atlarken form alan adlarını, değerlerini ve dosya adlarını tarar.",
      "Reload GeoIP database": "GeoIP veritabanını yeniden yükle",
      "GeoIP database reloaded.": "GeoIP veritabanı yeniden yüklendi.",
      "No GeoIP database path configured.": "GeoIP veritabanı yolu yapılandırılmamış.",
      "Failed to reload GeoIP database.": "GeoIP veritabanı yeniden yüklenemedi.",
      "Challenge provider": "Doğrulama sağlayıcısı",
      "Built-in Proof-of-Work": "Yerleşik Proof-of-Work",
      "Cloudflare Turnstile": "Cloudflare Turnstile",
      "hCaptcha": "hCaptcha",
      "Site key": "Site anahtarı",
      "Secret key": "Gizli anahtar",
      "Saved secret key is hidden. Enter a new value to replace it.": "Kaydedilen gizli anahtar gizlidir. Değiştirmek için yeni bir değer girin.",
      "Clear saved secret key": "Kaydedilen gizli anahtarı temizle",
      "Challenge site key is required for CAPTCHA providers.": "CAPTCHA sağlayıcıları için site anahtarı gereklidir.",
      "Challenge secret key is required for CAPTCHA providers.": "CAPTCHA sağlayıcıları için gizli anahtar gereklidir.",
      "Built-in response leak rules": "Yerleşik yanıt sızıntısı kuralları",
      "Credit card numbers (Luhn)": "Kredi kartı numaraları (Luhn)",
      "API keys & JWTs": "API anahtarları ve JWT'ler",
      "Private keys (PEM)": "Özel anahtarlar (PEM)",
      "Stack traces": "Yığın izleri (stack trace)",
      "Database errors": "Veritabanı hataları",
      "Custom leak patterns (id | name | regex, one per line)": "Özel sızıntı kalıpları (id | ad | regex, her satırda bir)",
      "Each custom regex is masked in place (or logged in Monitor mode).": "Her özel regex yerinde maskelenir (veya İzleme modunda yalnızca loglanır).",
      "Custom leak rule must be in 'id | name | regex' format.": "Özel sızıntı kuralı 'id | ad | regex' biçiminde olmalıdır.",
      "Client fingerprinting (JA4H / TLS)": "İstemci parmak izi (JA4H / TLS)",
      "Enable client fingerprint policy": "İstemci parmak izi politikasını etkinleştir",
      "Block or challenge clients matching configured JA4H HTTP or TLS profiles.": "Yapılandırılmış JA4H HTTP veya TLS profilleriyle eşleşen istemcileri engeller veya doğrular.",
      "Blocked JA4H fingerprints (one per line)": "Engellenen JA4H parmak izleri (her satırda bir)",
      "Challenged JA4H fingerprints (one per line)": "Doğrulanan JA4H parmak izleri (her satırda bir)",
      "Blocked TLS profiles (one per line)": "Engellenen TLS profilleri (her satırda bir)",
      "Scoped rate-limit rules": "Kapsamlı hız sınırı kuralları",
      "Add scoped rule": "Kapsamlı kural ekle",
      "No scoped rate-limit rules configured.": "Kapsamlı hız sınırı kuralı yapılandırılmadı.",
      "Rule ID": "Kural kimliği",
      "Rule name": "Kural adı",
      "Host (optional, supports *.domain)": "Alan adı (isteğe bağlı, *.domain destekler)",
      "Path prefix (optional)": "Yol öneki (isteğe bağlı)",
      "Methods (comma separated, empty = all)": "Yöntemler (virgülle ayrılmış, boş = tümü)",
      "Action": "Eylem",
      "Return 429": "429 döndür",
      "Serve challenge": "Doğrulama göster",
      "Temporarily ban": "Geçici yasakla",
      "Ban TTL (s)": "Yasak süresi (sn)",
      "Login brute-force protection": "Giriş kaba kuvvet koruması",
      "Add brute-force rule": "Kaba kuvvet kuralı ekle",
      "No brute-force rules configured.": "Kaba kuvvet kuralı yapılandırılmadı.",
      "Status codes (comma separated)": "Durum kodları (virgülle ayrılmış)",
      "Max failures": "Maks. hata",
      "Window (s)": "Pencere (sn)",
      "Scoped rule ID is required.": "Kapsamlı kural kimliği gereklidir.",
      "Scoped rule RPS must be a positive integer.": "Kapsamlı kural RPS değeri pozitif bir tam sayı olmalıdır.",
      "Brute-force rule ID and path prefix starting with '/' are required.": "Kaba kuvvet kural kimliği ve '/' ile başlayan yol öneki gereklidir.",
      "Brute-force max failures, window, and ban TTL must be positive integers.": "Kaba kuvvet maks. hata, pencere ve yasak süresi pozitif tam sayılar olmalıdır.",
      "Dropped log / syslog": "Düşen log / syslog",
      "disk / queue / errors": "disk / kuyruk / hata",
      "Expiring soon": "Süresi yaklaşıyor",
      "Expired": "Süresi doldu",
      "Operations & Security": "Operasyon ve Güvenlik",
      "WAF dry-run rule tester": "WAF deneme (dry-run) kural test aracı",
      "Test a synthetic HTTP request against the live WAF without logging, alerting, or banning.": "Canlı WAF'a karşı loglama, uyarı veya yasaklama olmadan sentetik bir HTTP isteği test edin.",
      "Run WAF test": "WAF testini çalıştır",
      "Method": "Yöntem",
      "Query string": "Sorgu dizesi",
      "Headers (Name: Value, one per line)": "Başlıklar (Ad: Değer, her satırda bir)",
      "Content-Type": "Content-Type",
      "Request body": "İstek gövdesi",
      "Change admin password": "Yönetici şifresini değiştir",
      "Revokes all other active sessions after saving.": "Kaydettikten sonra diğer tüm etkin oturumları sonlandırır.",
      "Current password": "Mevcut şifre",
      "New password": "Yeni şifre",
      "Confirm new password": "Yeni şifreyi onayla",
      "Update password": "Şifreyi güncelle",
      "New passwords do not match.": "Yeni şifreler eşleşmiyor.",
      "Password updated and other sessions revoked.": "Şifre güncellendi ve diğer oturumlar sonlandırıldı.",
      "Config backup & restore": "Yapılandırma yedekleme ve geri yükleme",
      "Download a sanitized JSON backup (secrets redacted) or restore hosts and settings while preserving existing secrets, admin account, and certificates.": "Gizli bilgileri ayıklanmış bir JSON yedeği indirin veya mevcut gizli bilgileri, yönetici hesabını ve sertifikaları koruyarak ana bilgisayarları ve ayarları geri yükleyin.",
      "Download backup (JSON)": "Yedeği indir (JSON)",
      "Backup JSON payload": "Yedek JSON içeriği",
      "Restore configuration": "Yapılandırmayı geri yükle",
      "Replace current hosts and settings with the pasted backup? Admin account, certificates, and omitted secrets will be preserved.": "Mevcut ana bilgisayarlar ve ayarlar yapıştırılan yedekle değiştirilsin mi? Yönetici hesabı, sertifikalar ve boş bırakılan gizli bilgiler korunacaktır.",
      "Configuration restored.": "Yapılandırma geri yüklendi.",
      "Invalid JSON backup payload.": "Geçersiz JSON yedek içeriği.",
      "Admin audit log": "Yönetici denetim günlüğü",
      "No audit entries yet.": "Henüz denetim kaydı yok.",
      "User": "Kullanıcı",
      "Target": "Hedef",
      "Detail": "Detay",
      "Failed to load audit log.": "Denetim günlüğü yüklenemedi.",
      "Failed to run WAF test.": "WAF testi çalıştırılamadı."
    },
    "de": {
      "rwaf — Admin Console": "rwaf — Admin-Konsole",
      "rwaf edge control": "rwaf Edge-Kontrolle",
      "rwaf admin console · edge proxy and WAF control plane": "rwaf Admin-Konsole · Edge-Proxy- und WAF-Kontrollzentrale",
      "Skip to main content": "Zum Hauptinhalt springen",
      "Initializing console…": "Konsole wird initialisiert…",
      "Console could not start.": "Konsole konnte nicht gestartet werden.",
      "Retry connection": "Verbindung erneut versuchen",
      "Sign in": "Anmelden",
      "Set up admin account": "Administrator-Konto einrichten",
      "No admin account exists yet. Create the single administrator for this console.": "Es existiert noch kein Administratorkonto. Erstellen Sie den einzigen Administrator für diese Konsole.",
      "Enter admin credentials to manage proxy hosts, certificates and WAF policy.": "Geben Sie die Administrator-Anmeldedaten ein, um Proxy-Hosts, Zertifikate und WAF-Richtlinie zu verwalten.",
      "Admin username": "Administrator-Benutzername",
      "Username": "Benutzername",
      "Password": "Passwort",
      "min. 8 characters": "mind. 8 Zeichen",
      "Confirm password": "Passwort bestätigen",
      "Create admin account": "Administrator-Konto erstellen",
      "Same-origin API · HttpOnly session cookie · CSRF-protected mutations": "Same-Origin-API · HttpOnly-Sitzungscookie · CSRF-geschützte Änderungen",
      "Username is required.": "Benutzername ist erforderlich.",
      "Password must be at least 8 characters.": "Das Passwort muss mindestens 8 Zeichen lang sein.",
      "Passwords do not match.": "Passwörter stimmen nicht überein.",
      "Creating account…": "Konto wird erstellt…",
      "Admin account created.": "Administrator-Konto erstellt.",
      "Setup failed.": "Einrichtung fehlgeschlagen.",
      "Enter both username and password.": "Geben Sie Benutzername und Passwort ein.",
      "Signing in…": "Anmeldung läuft…",
      "Sign in failed.": "Anmeldung fehlgeschlagen.",
      "Log out": "Abmelden",
      "Logout failed.": "Abmeldung fehlgeschlagen.",
      "Session expired or unauthorized. Sign in again.": "Sitzung abgelaufen oder nicht autorisiert. Bitte erneut anmelden.",
      "Running rwaf version": "Laufende rwaf-Version",
      "Language": "Sprache",
      "Dashboard": "Dashboard",
      "Proxy Hosts": "Proxy-Hosts",
      "SSL Certificates": "SSL-Zertifikate",
      "Settings": "Einstellungen",
      "Overview": "Übersicht",
      "Routing": "Routing",
      "TLS": "TLS",
      "Policy": "Richtlinie",
      "Maintenance": "Wartung",
      "Custom": "Benutzerdefiniert",
      "Automated": "Automatisiert",
      "Store": "Speicher",
      "Live edge proxy and certificate status.": "Live-Status von Edge-Proxy und Zertifikaten.",
      "Map domains to upstream services and toggle WAF per host.": "Domains Upstream-Diensten zuordnen und WAF pro Host umschalten.",
      "Upload custom PEM certificates or request automated issuance.": "Benutzerdefinierte PEM-Zertifikate hochladen oder automatische Ausstellung anfordern.",
      "WAF rule engine, rate limiting and IP blacklist. Changes apply live.": "WAF-Regel-Engine, Ratenbegrenzung und IP-Sperrliste. Änderungen gelten sofort.",
      "Configured proxy hosts": "Konfigurierte Proxy-Hosts",
      "Installed certificates": "Installierte Zertifikate",
      "WAF and traffic settings": "WAF- und Datenverkehrseinstellungen",
      "Custom WAF rules": "Benutzerdefinierte WAF-Regeln",
      "Traffic controls": "Datenverkehrssteuerung",
      "Certificate watch": "Zertifikat-Überwachung",
      "Software update": "Software-Update",
      "Actions": "Aktionen",
      "Domains": "Domains",
      "Upstream": "Upstream",
      "Certificate": "Zertifikat",
      "WAF": "WAF",
      "Status": "Status",
      "Source": "Quelle",
      "Expires": "Läuft ab",
      "Remaining": "Verbleibend",
      "Last error": "Letzter Fehler",
      "ID": "ID",
      "Category": "Kategorie",
      "Kind": "Art",
      "Pattern": "Muster",
      "Score": "Bewertung",
      "Proxy hosts": "Proxy-Hosts",
      "Certificates": "Zertifikate",
      "Refresh": "Aktualisieren",
      "Retry": "Erneut versuchen",
      "Delete": "Löschen",
      "Edit": "Bearbeiten",
      "Enable": "Aktivieren",
      "Disable": "Deaktivieren",
      "Remove": "Entfernen",
      "Enable proxy host {label}": "Proxy-Host {label} aktivieren",
      "Disable proxy host {label}": "Proxy-Host {label} deaktivieren",
      "Edit proxy host {label}": "Proxy-Host {label} bearbeiten",
      "Delete proxy host {label}": "Proxy-Host {label} löschen",
      "Delete certificate for {label}": "Zertifikat für {label} löschen",
      "Certificate ID: {id}": "Zertifikat-ID: {id}",
      "routes on the edge": "Routen am Edge",
      "stored TLS records": "gespeicherte TLS-Einträge",
      "Expiring ≤ {days} days": "Läuft in ≤ {days} Tagen ab",
      "Certificates expiring within {days} days": "Zertifikate, die innerhalb von {days} Tagen ablaufen",
      "action recommended": "Aktion empfohlen",
      "all clear": "alles in Ordnung",
      "No certificates expiring soon.": "Keine Zertifikate laufen demnächst ab.",
      "All stored certificates are valid for more than 30 days.": "Alle gespeicherten Zertifikate sind länger als 30 Tage gültig.",
      "OK": "OK",
      "expired {days}d ago": "vor {days} Tagen abgelaufen",
      "expires today": "läuft heute ab",
      "in {days} days": "in {days} Tagen",
      "Upload certificate": "Zertifikat hochladen",
      "Request Let's Encrypt certificate": "Let's-Encrypt-Zertifikat anfordern",
      "Request certificate": "Zertifikat anfordern",
      "Certificate PEM": "Zertifikat-PEM",
      "Private key PEM": "Privater Schlüssel PEM",
      "Domain": "Domain",
      "Comma or newline separated. Must match the certificate SANs.": "Mit Komma oder Zeilenumbruch getrennt. Muss den SANs des Zertifikats entsprechen.",
      "Public certificate chain in PEM format.": "Öffentliche Zertifikatskette im PEM-Format.",
      "Key material is sent once and never returned by the API.": "Schlüsselmaterial wird einmal gesendet und nie von der API zurückgegeben.",
      "HTTP-01 validation requires a reachable HTTP listener on port 80.": "Die HTTP-01-Validierung erfordert einen erreichbaren HTTP-Listener auf Port 80.",
      "Automated issuance is available when ACME is configured on the server. Custom upload works now.": "Automatische Ausstellung ist verfügbar, wenn ACME auf dem Server konfiguriert ist. Manueller Upload funktioniert sofort.",
      "Certificate uploaded.": "Zertifikat hochgeladen.",
      "Certificate deleted.": "Zertifikat gelöscht.",
      "Certificate request accepted. Issuance is pending.": "Zertifikatsanfrage akzeptiert. Ausstellung steht aus.",
      "Let's Encrypt request accepted.": "Let's-Encrypt-Anfrage akzeptiert.",
      "Certificate request failed.": "Zertifikatsanfrage fehlgeschlagen.",
      "Upload failed.": "Hochladen fehlgeschlagen.",
      "Upload new manual certificate…": "Neues manuelles Zertifikat hochladen…",
      "Uploading…": "Wird hochgeladen…",
      "Requesting…": "Wird angefordert…",
      "No certificates installed.": "Keine Zertifikate installiert.",
      "Upload a PEM certificate and key to enable HTTPS for proxy hosts.": "Laden Sie ein PEM-Zertifikat und einen Schlüssel hoch, um HTTPS für Proxy-Hosts zu aktivieren.",
      "Delete certificate": "Zertifikat löschen",
      "Remove the certificate for {domains}? Hosts referencing it must be updated first.": "Zertifikat für {domains} entfernen? Hosts, die darauf verweisen, müssen zuerst aktualisiert werden.",
      "Automatic issuance is not available ({error}). Upload a custom certificate in the meantime.": "Automatische Ausstellung nicht verfügbar ({error}). Laden Sie in der Zwischenzeit ein eigenes Zertifikat hoch.",
      "Add proxy host": "Proxy-Host hinzufügen",
      "Edit proxy host": "Proxy-Host bearbeiten",
      "Save host": "Host speichern",
      "Create host": "Host erstellen",
      "Saving…": "Speichern…",
      "Comma or newline separated hostnames routed to this upstream.": "Komma- oder zeilengetrennte Hostnamen, die an diesen Upstream weitergeleitet werden.",
      "Upstream scheme": "Upstream-Schema",
      "Upstream host": "Upstream-Host",
      "Upstream port": "Upstream-Port",
      "Protocol used to contact the upstream service.": "Protokoll zur Kommunikation mit dem Upstream-Dienst.",
      "Hostname or IP address of the backend.": "Hostname oder IP-Adresse des Backends.",
      "1–65535.": "1–65535.",
      "Enable SSL certificate": "SSL-Zertifikat aktivieren",
      "Serve HTTPS for these domains using a certificate.": "HTTPS für diese Domains mit einem Zertifikat bereitstellen.",
      "Certificate source": "Zertifikatsquelle",
      "Choose automatic Let's Encrypt (ACME) issuance or a manual PEM certificate.": "Automatische Let's-Encrypt-Ausstellung (ACME) oder ein manuelles PEM-Zertifikat wählen.",
      "Let's Encrypt (ACME)": "Let's Encrypt (ACME)",
      "Manual SSL certificate": "Manuelles SSL-Zertifikat",
      "Manual certificate": "Manuelles Zertifikat",
      "Select an uploaded manual certificate or upload a new one.": "Ein hochgeladenes manuelles Zertifikat auswählen oder ein neues hochladen.",
      "Select a manual certificate or upload a new one.": "Ein manuelles Zertifikat auswählen oder ein neues hochladen.",
      "Paste the manual certificate PEM.": "Manuelles Zertifikat-PEM einfügen.",
      "Manual certificate PEM": "Manuelles Zertifikat PEM",
      "Manual private key PEM": "Manueller privater Schlüssel PEM",
      "Paste the manual private key PEM.": "Manuellen privaten Schlüssel PEM einfügen.",
      "PEM certificate chain covering the domains above.": "PEM-Zertifikatskette, die die oben genannten Domains abdeckt.",
      "Key material is stored in state and never returned by the API.": "Schlüsselmaterial wird im Zustand gespeichert und nie von der API zurückgegeben.",
      "Saves the host and requests a Let's Encrypt (ACME HTTP-01) certificate for the domains above. Requires acme.email in config.json and port 80 reachable from the internet. An existing matching ACME certificate is reused.": "Speichert den Host und fordert ein Let's-Encrypt-(ACME-HTTP-01)-Zertifikat für die oben genannten Domains an. Erfordert acme.email in config.json und Port 80 aus dem Internet erreichbar. Ein vorhandenes passendes ACME-Zertifikat wird wiederverwendet.",
      "(not found)": "(nicht gefunden)",
      "A certificate already covers one of these domains ({cert}). Delete it on SSL Certificates or choose Manual SSL certificate.": "Ein Zertifikat deckt bereits eine dieser Domains ab ({cert}). Löschen Sie es unter SSL-Zertifikate oder wählen Sie Manuelles SSL-Zertifikat.",
      "Existing certificate ({cert}) is also used by another host. Change that host first or manage it on SSL Certificates.": "Das vorhandene Zertifikat ({cert}) wird auch von einem anderen Host verwendet. Ändern Sie zuerst diesen Host oder verwalten Sie es unter SSL-Zertifikate.",
      "Proxy host enabled": "Proxy-Host aktiviert",
      "When disabled, requests for these domains are not proxied and fall back to the default route.": "Wenn deaktiviert, werden Anfragen für diese Domains nicht weitergeleitet und fallen auf die Standardroute zurück.",
      "WAF protection enabled": "WAF-Schutz aktiviert",
      "Apply WAF inspection and rate limiting to requests for this host.": "WAF-Prüfung und Ratenbegrenzung auf Anfragen für diesen Host anwenden.",
      "Failed to save proxy host.": "Proxy-Host konnte nicht gespeichert werden.",
      "Proxy host created.": "Proxy-Host erstellt.",
      "Proxy host updated.": "Proxy-Host aktualisiert.",
      "Proxy host deleted.": "Proxy-Host gelöscht.",
      "Proxy host enabled.": "Proxy-Host aktiviert.",
      "Proxy host disabled.": "Proxy-Host deaktiviert.",
      "Failed to update proxy host.": "Proxy-Host konnte nicht aktualisiert werden.",
      "Delete proxy host": "Proxy-Host löschen",
      "Delete host": "Host löschen",
      "Remove the route for {domains}? Requests for these domains will fall back to the default route.": "Route für {domains} entfernen? Anfragen für diese Domains fallen auf die Standardroute zurück.",
      "No proxy hosts configured.": "Keine Proxy-Hosts konfiguriert.",
      "Add a host to route a domain to an upstream service.": "Fügen Sie einen Host hinzu, um eine Domain an einen Upstream-Dienst weiterzuleiten.",
      "Loading proxy hosts…": "Proxy-Hosts werden geladen…",
      "Failed to load proxy hosts.": "Proxy-Hosts konnten nicht geladen werden.",
      "Loading certificates…": "Zertifikate werden geladen…",
      "Failed to load certificates.": "Zertifikate konnten nicht geladen werden.",
      "Loading overview…": "Übersicht wird geladen…",
      "Failed to load dashboard.": "Dashboard konnte nicht geladen werden.",
      "Loading settings…": "Einstellungen werden geladen…",
      "Failed to load settings.": "Einstellungen konnten nicht geladen werden.",
      "Loading…": "Lädt…",
      "Request failed.": "Anfrage fehlgeschlagen.",
      "Request failed with status {status}.": "Anfrage mit Status {status} fehlgeschlagen.",
      "Network error — the admin server could not be reached.": "Netzwerkfehler — der Admin-Server war nicht erreichbar.",
      "Could not reach the admin API.": "Die Admin-API war nicht erreichbar.",
      "Retry failed.": "Wiederholen fehlgeschlagen.",
      "Unexpected error.": "Unerwarteter Fehler.",
      "Unexpected error: {message}": "Unerwarteter Fehler: {message}",
      "Unexpected startup error.": "Unerwarteter Startfehler.",
      "Requests per second": "Anfragen pro Sekunde",
      "Burst size": "Burst-Größe",
      "Anomaly threshold": "Anomalie-Schwellenwert",
      "Sustained rate limit per client IP.": "Dauerhafes Ratenlimit pro Client-IP.",
      "Optional. Leave empty for automatic default.": "Optional. Leer lassen für automatischen Standard.",
      "Requests reaching or exceeding this score are blocked.": "Anfragen, die diesen Wert erreichen oder überschreiten, werden blockiert.",
      "Blacklisted IPs": "Gesperrte IPs",
      "One IP address per line.": "Eine IP-Adresse pro Zeile.",
      "Automatic": "Automatisch",
      "No custom rules. Builtin rules apply until custom rules are added.": "Keine benutzerdefinierten Regeln. Integrierte Regeln gelten, bis benutzerdefinierte Regeln hinzugefügt werden.",
      "Rule ID": "Regel-ID",
      "Rule category": "Regelkategorie",
      "Rule kind": "Regelart",
      "Rule pattern": "Regelmuster",
      "Rule score": "Regelbewertung",
      "Remove rule row": "Regelzeile entfernen",
      "Add rule": "Regel hinzufügen",
      "Rule row {row}: score must be a positive integer.": "Regelzeile {row}: Bewertung muss eine positive ganze Zahl sein.",
      "Rule row {row}: pattern must not be empty.": "Regelzeile {row}: Muster darf nicht leer sein.",
      "Requests per second must be a positive integer.": "Anfragen pro Sekunde muss eine positive ganze Zahl sein.",
      "Burst size must be a positive integer or left empty.": "Burst-Größe muss eine positive ganze Zahl sein oder leer bleiben.",
      "Anomaly threshold must be a positive integer.": "Der Anomalie-Schwellenwert muss eine positive ganze Zahl sein.",
      "Save settings": "Einstellungen speichern",
      "Revert changes": "Änderungen zurücknehmen",
      "Settings saved and applied live.": "Einstellungen gespeichert und sofort angewendet.",
      "Settings saved and applied.": "Einstellungen gespeichert und angewendet.",
      "Failed to save settings.": "Einstellungen konnten nicht gespeichert werden.",
      "Current version: ": "Aktuelle Version: ",
      "Check for updates": "Nach Updates suchen",
      "Checking…": "Prüfe…",
      "Update": "Aktualisieren",
      "Updating…": "Aktualisiere…",
      "Update to {version}": "Auf {version} aktualisieren",
      "Latest version: {latest}": "Neueste Version: {latest}",
      "a newer release": "eine neuere Version",
      "latest": "neueste",
      "You are on the latest version.": "Sie verwenden die neueste Version.",
      "Could not check for updates: {error}": "Updates konnten nicht geprüft werden: {error}",
      "request failed": "Anfrage fehlgeschlagen",
      "Install update": "Update installieren",
      "Download and replace the running rwaf binary with {target}? The rwaf service must be restarted manually to apply the update.": "Die laufende rwaf-Binary durch {target} herunterladen und ersetzen? Der rwaf-Dienst muss manuell neu gestartet werden, um das Update anzuwenden.",
      "Update now": "Jetzt aktualisieren",
      "Downloading and applying update…": "Update wird heruntergeladen und angewendet…",
      "Empty update response.": "Leere Update-Antwort.",
      "Updated to {version}.": "Auf {version} aktualisiert.",
      "the new version": "die neue Version",
      "Restart rwaf (systemctl restart rwaf, rc-service rwaf restart, or Restart-ScheduledTask rwaf) to apply.": "Starten Sie rwaf neu (systemctl restart rwaf, rc-service rwaf restart oder Restart-ScheduledTask rwaf), um anzuwenden.",
      "Update installed — restart rwaf to apply.": "Update installiert — starten Sie rwaf neu, um anzuwenden.",
      "Already up to date.": "Bereits aktuell.",
      "Update failed: {error}": "Update fehlgeschlagen: {error}",
      "acme": "acme",
      "custom": "benutzerdefiniert",
      "active": "aktiv",
      "pending": "ausstehend",
      "error": "Fehler",
      "unknown": "unbekannt",
      "on": "ein",
      "off": "aus",
      "enabled": "aktiviert",
      "disabled": "deaktiviert",
      "Cancel": "Abbrechen",
      "Confirm": "Bestätigen",
      "Enter at least one domain.": "Geben Sie mindestens eine Domain ein.",
      "Enter the upstream host.": "Geben Sie den Upstream-Host ein.",
      "Upstream port must be an integer between 1 and 65535.": "Der Upstream-Port muss eine ganze Zahl zwischen 1 und 65535 sein.",
      "Paste the certificate PEM.": "Fügen Sie das Zertifikat-PEM ein.",
      "Paste the private key PEM.": "Fügen Sie den privaten Schlüssel PEM ein.",
      "Failed to delete certificate.": "Zertifikat konnte nicht gelöscht werden.",
      "Failed to delete proxy host.": "Proxy-Host konnte nicht gelöscht werden.",
      "Restarting rwaf service automatically…": "rwaf-Dienst wird automatisch neu gestartet…",
      "Update installed — rwaf is restarting.": "Update installiert — rwaf wird neu gestartet.",
      "Download and replace the running rwaf binary with {target}? Managed Linux services restart automatically; other setups need a manual restart.": "Die laufende rwaf-Binary durch {target} herunterladen und ersetzen? Verwaltete Linux-Dienste starten automatisch neu; andere Setups müssen manuell neu gestartet werden.",
      "none": "keines",
      "Up to date": "Aktuell",
      "Update available": "Update verfügbar",
      "Check failed": "Prüfung fehlgeschlagen",
      "Checking for updates…": "Suche nach Updates…",
      "No newer release available.": "Keine neuere Version verfügbar.",
      "WAF mode": "WAF-Modus",
      "Block": "Blockieren",
      "Monitor (log only)": "Überwachen (nur Protokoll)",
      "Enforce WAF rule blocks (403) or log detections without blocking. Rate limits, IP blacklist and size limits stay active.": "WAF-Regelblockierungen (403) durchsetzen oder Treffer nur protokollieren. Ratenlimits, IP-Sperrliste und Größenlimits bleiben aktiv.",
      "Max request body (bytes)": "Max. Anfragetext (Bytes)",
      "Optional (default 10485760 = 10 MiB). Leave empty for unlimited.": "Optional (Standard 10485760 = 10 MiB). Leer lassen für unbegrenzt.",
      "Unlimited": "Unbegrenzt",
      "Max request body must be a positive integer or left empty.": "Max. Anfragetext muss eine positive ganze Zahl sein oder leer bleiben.",
      "Inherit global": "Global übernehmen",
      "Optional per-host override in bytes. Leave empty to use global setting.": "Optionale Host-Überschreibung in Bytes. Leer lassen für die globale Einstellung.",
      "Blacklisted IPs / CIDRs": "Gesperrte IPs / CIDRs",
      "One IP address or CIDR range per line (e.g. 203.0.113.10 or 198.51.100.0/24).": "Eine IP-Adresse oder ein CIDR-Bereich pro Zeile (z. B. 203.0.113.10 oder 198.51.100.0/24).",
      "Allowlisted IPs / CIDRs": "Erlaubte IPs / CIDRs",
      "Trusted IPs or CIDRs that bypass blacklist, rate limiting and WAF rules.": "Vertrauenswürdige IPs/CIDRs, die Sperrliste, Ratenlimit und WAF-Regeln umgehen.",
      "Trusted proxies (CIDRs)": "Vertrauenswürdige Proxys (CIDRs)",
      "Upstream proxy/LB IPs or CIDRs trusted for X-Forwarded-For / X-Real-IP headers.": "Vorgelagerte Proxy-/LB-IPs oder CIDRs für X-Forwarded-For / X-Real-IP Header.",
      "Per-URI requests/sec": "Anfragen/Sek. pro URI",
      "Optional limit per client IP + host + path. Leave empty to disable.": "Optionales Limit pro Client-IP + Host + Pfad. Leer lassen zum Deaktivieren.",
      "Per-URI burst size": "Burst-Größe pro URI",
      "Optional burst for per-URI limit (defaults to per-URI RPS).": "Optionaler Burst für das URI-Limit (Standard: URI-RPS).",
      "Disabled": "Deaktiviert",
      "Per-URI requests per second must be a positive integer or left empty.": "Anfragen pro Sekunde pro URI muss eine positive ganze Zahl sein oder leer bleiben.",
      "Per-URI burst size must be a positive integer or left empty.": "Burst-Größe pro URI muss eine positive ganze Zahl sein oder leer bleiben.",
      "Per-URI burst size requires per-URI requests per second.": "Burst-Größe pro URI erfordert Anfragen pro Sekunde pro URI.",
      "Target": "Ziel",
      "Rule target": "Regelziel",
      "any": "alle",
      "path": "Pfad",
      "query": "Abfrage",
      "headers": "Header",
      "user_agent": "user_agent",
      "referer": "referer",
      "cookie": "Cookie",
      "body": "Textkörper",
      "Body inspection limit (bytes)": "Body-Prüflimit (Bytes)",
      "Inspect up to N bytes of JSON/form/text request bodies (default 65536 = 64 KiB, max 10 MiB). Leave empty to disable.": "Prüft bis zu N Bytes von JSON-/Form-/Text-Anfragetexten (Standard 65536 = 64 KiB, max. 10 MiB). Leer lassen zum Deaktivieren.",
      "Body inspection limit must be between 1 and 10485760 bytes or left empty.": "Das Body-Prüflimit muss zwischen 1 und 10485760 Bytes liegen oder leer bleiben.",
      "Response security headers": "Antwort-Sicherheitsheader",
      "Enable security headers": "Sicherheitsheader aktivieren",
      "Strip leaky server headers (Server, X-Powered-By, etc.) and inject security headers on proxied responses.": "Server-Header (Server, X-Powered-By usw.) aus Proxy-Antworten entfernen und Sicherheitsheader setzen.",
      "Strip Server / X-Powered-By headers": "Server- / X-Powered-By-Header entfernen",
      "Remove Server, X-Powered-By, X-AspNet-Version, and X-AspNetMvc-Version from upstream responses.": "Server, X-Powered-By, X-AspNet-Version und X-AspNetMvc-Version aus Upstream-Antworten entfernen.",
      "Send X-Content-Type-Options: nosniff": "X-Content-Type-Options: nosniff senden",
      "Prevent MIME-type sniffing by browsers.": "MIME-Type-Sniffing durch Browser verhindern.",
      "X-Frame-Options": "X-Frame-Options",
      "e.g. SAMEORIGIN or DENY. Leave empty to omit.": "z. B. SAMEORIGIN oder DENY. Leer lassen zum Auslassen.",
      "Referrer-Policy": "Referrer-Policy",
      "e.g. strict-origin-when-cross-origin. Leave empty to omit.": "z. B. strict-origin-when-cross-origin. Leer lassen zum Auslassen.",
      "Strict-Transport-Security (HSTS)": "Strict-Transport-Security (HSTS)",
      "Sent on HTTPS responses only. Leave empty to omit.": "Nur bei HTTPS-Antworten gesendet. Leer lassen zum Auslassen.",
      "Content-Security-Policy": "Content-Security-Policy",
      "Optional CSP header value. Leave empty to omit.": "Optionaler CSP-Header-Wert. Leer lassen zum Auslassen.",
      "Header value must not contain CR or LF characters.": "Der Header-Wert darf keine CR- oder LF-Zeichen enthalten.",
      "Additional upstreams (host:port)": "Zusätzliche Upstreams (host:port)",
      "Optional backup/load-balanced targets, one host:port per line (round-robin with failover).": "Optionale Backup-/Load-Balancing-Ziele, ein host:port pro Zeile (Round-Robin mit Failover).",
      "Connect timeout (ms)": "Verbindungs-Timeout (ms)",
      "Default 5000 ms.": "Standard 5000 ms.",
      "Read timeout (ms)": "Lese-Timeout (ms)",
      "Default 30000 ms.": "Standard 30000 ms.",
      "Write timeout (ms)": "Schreib-Timeout (ms)",
      "Health check interval (s)": "Health-Check-Intervall (s)",
      "Optional TCP probe interval (defaults to 10s when multiple upstreams are set).": "Optionales TCP-Prüfintervall (Standard 10 s bei mehreren Upstreams).",
      "Additional upstream '{line}' must be in host:port format with port 1–65535.": "Zusätzlicher Upstream '{line}' muss im Format host:port mit Port 1–65535 sein.",
      "Timeout and health check values must be positive integers or left empty.": "Timeout- und Health-Check-Werte müssen positive ganze Zahlen sein oder leer bleiben.",
      "GeoIP country filtering": "GeoIP-Länderfilter",
      "Blocked countries (ISO-2)": "Gesperrte Länder (ISO-2)",
      "Comma or newline separated 2-letter country codes to block with 403 (requires geoip.db_path in config.json).": "Durch Komma oder Zeilenumbruch getrennte 2-stellige Ländercodes zum Blockieren mit 403 (erfordert geoip.db_path in config.json).",
      "Allowed countries (ISO-2)": "Erlaubte Länder (ISO-2)",
      "If set, ONLY these 2-letter country codes are allowed.": "Wenn gesetzt, sind NUR diese 2-stelligen Ländercodes erlaubt.",
      "Challenge countries (ISO-2)": "Challenge-Länder (ISO-2)",
      "Serve JS Proof-of-Work challenge to these countries when JS Challenge is enabled.": "Zeigt diesen Ländern eine JS-Proof-of-Work-Challenge an, wenn JS Challenge aktiviert ist.",
      "JS Challenge (Proof-of-Work)": "JS-Challenge (Proof-of-Work)",
      "Enable stateless JS Challenge": "Stateless JS-Challenge aktivieren",
      "Require browsers to solve a lightweight SHA-256 Proof-of-Work challenge and receive an HMAC-signed cookie.": "Erfordert das Lösen einer leichten SHA-256-Aufgabe mit anschließendem HMAC-signiertem Cookie.",
      "Difficulty (leading zero bits)": "Schwierigkeit (führende Null-Bits)",
      "8–24 bits (default 16). Higher values slow down bots more.": "8–24 Bits (Standard 16). Höhere Werte verlangsamen Bots stärker.",
      "Pass cookie TTL (seconds)": "Cookie-Gültigkeit (Sekunden)",
      "60–86400 seconds (default 1800 = 30 min).": "60–86400 Sekunden (Standard 1800 = 30 Min.).",
      "Challenge score threshold": "Challenge-Score-Schwellenwert",
      "Optional WAF score that triggers JS Challenge before blocking. Leave empty to disable score trigger.": "Optionaler WAF-Score, der vor dem Blockieren eine JS-Challenge auslöst. Leer lassen zum Deaktivieren.",
      "JS Challenge enabled": "JS-Challenge aktiviert",
      "Require browser Proof-of-Work verification for all visitors to this host (when global JS Challenge is enabled).": "Browser-Proof-of-Work-Prüfung für alle Besucher dieses Hosts erzwingen (wenn globale JS-Challenge aktiv ist).",
      "Country code '{code}' must be 2 ASCII letters (e.g. TR, US, DE).": "Ländercode '{code}' muss aus 2 ASCII-Buchstaben bestehen (z. B. TR, US, DE).",
      "Challenge difficulty must be an integer between 8 and 24.": "Challenge-Schwierigkeit muss eine ganze Zahl zwischen 8 und 24 sein.",
      "Challenge cookie TTL must be an integer between 60 and 86400.": "Challenge-Cookie-TTL muss eine ganze Zahl zwischen 60 und 86400 sein.",
      "Challenge score threshold must be a positive integer or left empty.": "Challenge-Score-Schwellenwert muss eine positive ganze Zahl sein oder leer bleiben.",
      "Logs": "Logs",
      "Telemetry": "Telemetrie",
      "Traffic & security logs": "Datenverkehrs- & Sicherheitslogs",
      "Live WAF events, blocks, challenges and access logs.": "Live-WAF-Ereignisse, Blockierungen, Challenges und Zugriffslogs.",
      "Total requests": "Anfragen gesamt",
      "Blocked": "Blockiert",
      "Challenged": "Challenge",
      "Monitored": "Überwacht",
      "All actions": "Alle Aktionen",
      "allow": "erlaubt",
      "block": "blockiert",
      "monitor": "überwacht",
      "challenge": "challenge",
      "Filter by IP, host, path, rule…": "Nach IP, Host, Pfad oder Regel filtern…",
      "Auto-refresh": "Auto-Aktualisierung",
      "Clear logs": "Logs leeren",
      "Clear all stored traffic logs?": "Alle gespeicherten Verkehrslogs löschen?",
      "Logs cleared.": "Logs geleert.",
      "Load older": "Ältere laden",
      "Time": "Zeit",
      "Action": "Aktion",
      "Client IP": "Client-IP",
      "Host": "Host",
      "Request": "Anfrage",
      "Reason / Rules": "Grund / Regeln",
      "Latency": "Latenz",
      "No log entries match the current filters.": "Keine Logeinträge entsprechen den aktuellen Filtern.",
      "Loading logs…": "Logs werden geladen…",
      "Failed to load logs.": "Logs konnten nicht geladen werden.",
      "Failed to clear logs.": "Logs konnten nicht geleert werden.",
      "Rule mode": "Regelmodus",
      "Auto (built-in protections + custom rules)": "Automatisch (integrierter Schutz + eigene Regeln)",
      "Custom list only (ignore built-in rules)": "Nur eigene Liste (integrierte Regeln ignorieren)",
      "Keep all built-in protections on and add your own rules, or switch to a custom-only list.": "Integrierten Schutz aktiv lassen und eigene Regeln ergänzen oder nur eigene Regeln verwenden.",
      "Built-in protection categories": "Integrierte Schutzkategorien",
      "SQL Injection (SQLi)": "Datenbank-Angriffe (SQLi)",
      "Cross-Site Scripting (XSS)": "Schadcode-Einschleusung (XSS)",
      "Path Traversal / File Leak (LFI)": "Pfad-/Dateizugriff (LFI)",
      "Command Execution (RCE)": "Befehlsausführung (RCE)",
      "Scanner Bots": "Scanner-Bots",
      "Body inspection mode": "Body-Prüfmodus (POST/JSON)",
      "Auto (scan form/JSON/text, skip uploads)": "Automatisch (Formular/JSON/Text prüfen, Uploads überspringen)",
      "Custom list (selected content types only)": "Eigene Liste (nur gewählte Content-Types)",
      "Off (do not inspect request bodies)": "Aus (Anfragetext nicht prüfen)",
      "Excluded paths (one prefix per line)": "Ausgenommene Pfade (ein Präfix pro Zeile)",
      "Paths starting with these prefixes skip body inspection (e.g. /upload).": "Pfade mit diesen Präfixen überspringen die Body-Prüfung (z. B. /upload).",
      "Allowed content types (one per line)": "Zu prüfende Content-Types (einer pro Zeile)",
      "Used only in Custom list mode (e.g. application/json, text/).": "Nur im Modus Eigene Liste genutzt (z. B. application/json, text/).",
      "No custom rules yet. Built-in protections stay active in Auto mode.": "Noch keine eigenen Regeln. Im Automatikmodus bleibt der integrierte Schutz aktiv.",
      "No custom rules configured.": "Keine eigenen Regeln konfiguriert.",
      "Request header cleanup": "Request-Header-Bereinigung",
      "Enable upstream request header cleanup": "Header-Bereinigung für Upstream-Anfragen aktivieren",
      "Strip spoofable and internal headers before forwarding requests to upstreams.": "Entfernt fälschbare und interne Header vor dem Weiterleiten an Backends.",
      "Strip spoofing & proxy headers": "Spoofing- und Proxy-Header entfernen",
      "Removes X-Original-URL, X-Rewrite-URL, X-Forwarded-Prefix, Proxy, Via, and untrusted Forwarded / CF-Connecting-IP / True-Client-IP.": "Entfernt X-Original-URL, X-Rewrite-URL, X-Forwarded-Prefix, Proxy, Via sowie nicht vertrauenswürdige Forwarded / CF-Connecting-IP / True-Client-IP Header.",
      "Extra headers to strip (one per line)": "Zusätzlich zu entfernende Header (einer pro Zeile)",
      "Custom internal headers to remove before reaching the backend (e.g. X-Internal-Auth).": "Eigene interne Header, die vor dem Backend entfernt werden (z. B. X-Internal-Auth).",
      "Honeypot routing": "Honeypot-Routing",
      "Enable honeypot routing": "Honeypot-Routing aktivieren",
      "Silently route suspicious or WAF-blocked traffic to an isolated decoy server instead of returning 403.": "Leitet verdächtigen oder von der WAF blockierten Traffic still auf einen isolierten Täuschungsserver um statt 403 zu senden.",
      "Honeypot scheme": "Honeypot-Protokoll",
      "Honeypot host": "Honeypot-Host",
      "Honeypot port": "Honeypot-Port",
      "Route blocked WAF hits to honeypot": "Blockierte WAF-Treffer zum Honeypot leiten",
      "When enabled, WAF blocks are silently sent to the honeypot instead of returning 403.": "Wenn aktiv, werden WAF-Blockierungen still zum Honeypot geleitet.",
      "Honeypot score threshold": "Honeypot-Schwellenwert",
      "Optional WAF risk score that routes suspicious traffic to the honeypot before blocking.": "Optionaler WAF-Risikowert, ab dem Anfragen zum Honeypot geleitet werden.",
      "Honeypot": "Honeypot",
      "honeypot": "honeypot",
      "Filter by IP, host, path, rule, request ID…": "Nach IP, Host, Pfad, Regel oder Request-ID filtern…",
      "Path-based routing": "Pfadbasiertes Routing",
      "Add path route": "Pfadroute hinzufügen",
      "No path routes configured. All traffic uses the default upstream.": "Keine Pfadrouten konfiguriert. Der gesamte Traffic nutzt das Standard-Backend.",
      "Route specific URL prefixes (e.g. /api, /static) to separate upstream pools. Longest prefix wins.": "Leitet URL-Präfixe (z. B. /api, /static) an separate Backend-Pools. Das längste Präfix gewinnt.",
      "Path prefix": "Pfad-Präfix",
      "Path route": "Pfadroute",
      "Backend TLS & mTLS": "Backend-TLS & mTLS",
      "Configure custom backend TLS / mTLS": "Benutzerdefiniertes Backend-TLS / mTLS konfigurieren",
      "Override SNI, trust a custom backend CA, or present an mTLS client certificate to HTTPS upstreams.": "SNI überschreiben, eigene Backend-CA vertrauen oder mTLS-Client-Zertifikat an HTTPS-Backends senden.",
      "Custom TLS SNI": "Benutzerdefiniertes TLS-SNI",
      "Optional hostname sent during the HTTPS handshake with the backend.": "Optionaler Hostname für den HTTPS-Handshake mit dem Backend.",
      "Backend CA certificate (PEM)": "Backend-CA-Zertifikat (PEM)",
      "Optional private CA bundle used to verify the backend certificate.": "Optionales eigenes CA-Bundle zur Prüfung des Backend-Zertifikats.",
      "mTLS client certificate (PEM)": "mTLS-Client-Zertifikat (PEM)",
      "mTLS client private key (PEM)": "Privater mTLS-Client-Schlüssel (PEM)",
      "Leave empty to keep the saved private key.": "Leer lassen, um den gespeicherten privaten Schlüssel zu behalten.",
      "Leave empty to keep saved value.": "Leer lassen, um den gespeicherten Wert zu behalten.",
      "Clear saved webhook URL": "Gespeicherte Webhook-URL löschen",
      "Clear saved Telegram token": "Gespeichertes Telegram-Token löschen",
      "Saved": "Gespeichert",
      "mTLS key saved": "mTLS-Schlüssel gespeichert",
      "custom TLS": "eigenes TLS",
      "mTLS": "mTLS",
      "Path route prefix must start with '/'.": "Pfad-Präfix muss mit '/' beginnen.",
      "Path route upstream host is required.": "Backend-Host für Pfadroute ist erforderlich.",
      "Path route upstream port must be an integer between 1 and 65535.": "Backend-Port für Pfadroute muss zwischen 1 und 65535 liegen.",
      "Duplicate path route prefix.": "Doppeltes Pfad-Präfix.",
      "Honeypot host is required when honeypot routing is enabled.": "Honeypot-Host ist bei aktiviertem Honeypot-Routing erforderlich.",
      "Honeypot port must be an integer between 1 and 65535.": "Honeypot-Port muss zwischen 1 und 65535 liegen.",
      "Honeypot score threshold must be a positive integer or left empty.": "Honeypot-Schwellenwert muss eine positive Ganzzahl oder leer sein.",
      "Invalid header name in request header cleanup list.": "Ungültiger Header-Name in der Request-Header-Bereinigungsliste.",
      "Both client certificate and private key are required for mTLS.": "Für mTLS sind Client-Zertifikat und privater Schlüssel erforderlich.",
      "Customize WAF for this domain": "WAF für diese Domain anpassen",
      "Override global WAF mode, threshold, categories, body inspection, or rules just for this domain.": "Globalen WAF-Modus, Schwellenwert, Kategorien, Body-Prüfung oder Regeln nur für diese Domain überschreiben.",
      "Inherit global setting": "Globale Einstellung übernehmen",
      "Override built-in categories for this domain": "Integrierte Kategorien für diese Domain anpassen",
      "Domain custom rules": "Eigene Regeln für diese Domain",
      "Excluded path '{path}' must start with '/'.": "Ausgenommener Pfad '{path}' muss mit '/' beginnen.",
      "Content type '{ct}' must not contain spaces.": "Content-Type '{ct}' darf keine Leerzeichen enthalten.",
      "Scheme": "Schema",
      "Auto (form/JSON/text, skip uploads)": "Automatisch (Form/JSON/Text, Uploads überspringen)",
      "log only": "nur Protokoll",
      "redb + memory": "redb + Speicher",
      "Configure custom backend TLS / mTLS for this path": "Benutzerdefiniertes Backend-TLS / mTLS für diesen Pfad konfigurieren",
      "Override SNI, trust a custom backend CA, or present an mTLS client certificate to this path's pool.": "SNI für diesen Pfad-Pool überschreiben, eigener Backend-CA vertrauen oder mTLS-Client-Zertifikat senden.",
      "Response protection": "Antwortschutz",
      "Enable response protection": "Antwortschutz aktivieren",
      "Hide upstream 5xx error pages and inspect response bodies for sensitive data leaks.": "Upstream-5xx-Fehlerseiten ausblenden und Antwortkörper auf sensible Datenlecks prüfen.",
      "Hide upstream 5xx errors": "Upstream-5xx-Fehler ausblenden",
      "Show a sanitized rwaf error page instead of raw backend 5xx bodies.": "Eine bereinigte rwaf-Fehlerseite statt roher Backend-5xx-Körper anzeigen.",
      "Mask sensitive data in response bodies": "Sensible Daten in Antwortkörpern maskieren",
      "Detect credit cards, API/private keys, stack traces and database errors; mask matches or only log them.": "Kreditkarten, API-/private Schlüssel, Stacktraces und Datenbankfehler erkennen; Treffer maskieren oder nur protokollieren.",
      "Response leak mode": "Modus für Antwort-Leaks",
      "Mask matches": "Treffer maskieren",
      "Monitor only (log)": "Nur überwachen (Protokoll)",
      "Response inspection limit (bytes)": "Antwortprüfungslimit (Bytes)",
      "Inspect at most this many response body bytes (1024–5242880).": "Höchstens so viele Antwortkörper-Bytes prüfen (1024–5242880).",
      "Inspected response content types (one per line)": "Zu prüfende Antwort-Inhaltstypen (einer pro Zeile)",
      "Response body inspection is skipped for compressed responses.": "Die Antwortkörperprüfung wird bei komprimierten Antworten übersprungen.",
      "Response inspection limit must be between 1024 and 5242880 bytes.": "Das Antwortprüfungslimit muss zwischen 1024 und 5242880 Bytes liegen.",
      "Invalid content type in response inspection list.": "Ungültiger Inhaltstyp in der Antwortprüfungsliste.",
      "Optional health probe interval (defaults to 10s when multiple upstreams are set).": "Optionales Health-Check-Intervall (Standard 10s bei mehreren Upstreams).",
      "HTTP health check path": "HTTP-Health-Check-Pfad",
      "Optional HTTP GET probe path (for example /healthz). Leave empty to keep TCP-only probing.": "Optionaler HTTP-GET-Prüfpfad (z. B. /healthz). Leer lassen für reine TCP-Prüfung.",
      "HTTP health check status": "HTTP-Health-Check-Status",
      "Optional expected status code (default 200–399).": "Optionaler erwarteter Statuscode (Standard 200–399).",
      "HTTP health check Host": "HTTP-Health-Check-Host",
      "Optional Host header override for the health probe.": "Optionale Host-Header-Überschreibung für die Gesundheitsprüfung.",
      "HTTP health check path must start with '/' and contain no spaces.": "Der HTTP-Health-Check-Pfad muss mit '/' beginnen und darf keine Leerzeichen enthalten.",
      "HTTP health check status must be between 100 and 599 or left empty.": "Der HTTP-Health-Check-Status muss zwischen 100 und 599 liegen oder leer bleiben.",
      "HTTP health check Host header must not contain whitespace.": "Der HTTP-Health-Check-Host-Header darf keine Leerzeichen enthalten.",
      "Reason (e.g. waf)": "Grund (z. B. waf)",
      "Export CSV": "CSV exportieren",
      "Export JSON": "JSON exportieren",
      "Top attacker IPs": "Top-Angreifer-IPs",
      "Top triggered rules": "Häufigste ausgelöste Regeln",
      "Top blocked paths": "Häufigste blockierte Pfade",
      "Reason breakdown": "Aufschlüsselung nach Grund",
      "Traffic per minute (last 60 minutes)": "Datenverkehr pro Minute (letzte 60 Minuten)",
      "No data yet.": "Noch keine Daten.",
      "Block IP": "IP blockieren",
      "Allow IP": "IP erlauben",
      "Exclude path": "Pfad ausschließen",
      "IP added to blacklist.": "IP zur Sperrliste hinzugefügt.",
      "IP added to allowlist.": "IP zur Erlaubnisliste hinzugefügt.",
      "Path added to body inspection exclusions.": "Pfad zu den Body-Prüfungsausnahmen hinzugefügt.",
      "Failed to update settings.": "Einstellungen konnten nicht aktualisiert werden.",
      "Blocked requests": "Blockierte Anfragen",
      "Monitored requests": "Überwachte Anfragen",
      "all traffic logged": "gesamter Datenverkehr protokolliert",
      "403 / 429 / 413": "403 / 429 / 413",
      "Security watch": "Sicherheitsüberwachung",
      "Recent attacks": "Letzte Angriffe",
      "Open logs": "Logs öffnen",
      "No blocked requests logged yet.": "Noch keine blockierten Anfragen protokolliert.",
      "Blocked attacks and WAF detections will appear here.": "Blockierte Angriffe und WAF-Erkennungen erscheinen hier.",
      "Alerting": "Alarmierung",
      "Send webhook or Telegram notifications when blocks spike or watched reasons trigger.": "Webhook- oder Telegram-Benachrichtigungen senden, wenn Blockierungen ansteigen oder überwachte Gründe auslösen.",
      "Enable alerting": "Alarmierung aktivieren",
      "Requires a webhook URL or a Telegram bot token and chat ID.": "Erfordert eine Webhook-URL oder ein Telegram-Bot-Token und eine Chat-ID.",
      "Webhook URL": "Webhook-URL",
      "Optional HTTP(S) endpoint that receives alert JSON payloads.": "Optionaler HTTP(S)-Endpunkt, der Alarm-JSON-Nachrichten empfängt.",
      "Telegram bot token": "Telegram-Bot-Token",
      "Optional Telegram bot token from BotFather.": "Optionales Telegram-Bot-Token von BotFather.",
      "Telegram chat ID": "Telegram-Chat-ID",
      "Chat ID or @channel receiving Telegram alerts.": "Chat-ID oder @Kanal, der Telegram-Alarme empfängt.",
      "Block alert window (s)": "Blockierungs-Alarmfenster (s)",
      "Observe blocked requests over this sliding window (5–3600s).": "Blockierte Anfragen über dieses gleitende Fenster beobachten (5–3600 s).",
      "Block alert threshold": "Blockierungs-Alarmschwelle",
      "Alert when blocked requests reach this count in the window.": "Alarm senden, wenn blockierte Anfragen im Fenster diese Anzahl erreichen.",
      "Alert cooldown (s)": "Alarm-Abklingzeit (s)",
      "Minimum seconds between repeat alerts (0–3600).": "Mindestsekunden zwischen wiederholten Alarmen (0–3600).",
      "Watched reasons (one per line)": "Überwachte Gründe (einer pro Zeile)",
      "Send an immediate alert when any listed log reason occurs (e.g. waf, blacklist, response_leak, upstream_5xx).": "Sofort einen Alarm senden, wenn einer der aufgeführten Protokollgründe auftritt (z. B. waf, blacklist, response_leak, upstream_5xx).",
      "Alert on new attacker IP": "Alarm bei neuer Angreifer-IP",
      "Send an alert the first time a blocked request is seen from an IP.": "Alarm senden, wenn erstmals eine blockierte Anfrage von einer IP gesehen wird.",
      "Send test alert": "Testalarm senden",
      "Recent alerts": "Letzte Alarme",
      "Loading alerts…": "Alarme werden geladen…",
      "No alerts sent yet.": "Noch keine Alarme gesendet.",
      "Failed to load alert history.": "Alarmverlauf konnte nicht geladen werden.",
      "sent: {channels}": "gesendet: {channels}",
      "failed: {channels}": "fehlgeschlagen: {channels}",
      "Test alert sent via {channels}.": "Testalarm über {channels} gesendet.",
      "Test alert sent.": "Testalarm gesendet.",
      "Test alert failed: {error}": "Testalarm fehlgeschlagen: {error}",
      "Test alert failed.": "Testalarm fehlgeschlagen.",
      "Sending…": "Senden…",
      "Webhook URL must start with http:// or https:// and contain no whitespace.": "Die Webhook-URL muss mit http:// oder https:// beginnen und darf keine Leerzeichen enthalten.",
      "Both Telegram bot token and chat ID are required.": "Sowohl Telegram-Bot-Token als auch Chat-ID sind erforderlich.",
      "Telegram bot token and chat ID must not contain whitespace.": "Telegram-Bot-Token und Chat-ID dürfen keine Leerzeichen enthalten.",
      "Enable alerting requires a webhook URL or Telegram bot token and chat ID.": "Zum Aktivieren der Alarmierung sind eine Webhook-URL oder Telegram-Bot-Token und Chat-ID erforderlich.",
      "{label} must be an integer between {min} and {max}.": "{label} muss eine ganze Zahl zwischen {min} und {max} sein.",
      "Block alert window": "Blockierungs-Alarmfenster",
      "Alert cooldown": "Alarm-Abklingzeit",
      "Invalid reason in watched reasons list.": "Ungültiger Grund in der Liste der überwachten Gründe.",
      "Let's Encrypt / ACME": "Let's Encrypt / ACME",
      "Configure ACME HTTP-01 certificate issuance and renewal. Leave email empty to disable ACME; port 80 must be reachable from the internet.": "ACME-HTTP-01-Zertifikatsausstellung und -Erneuerung konfigurieren. E-Mail leer lassen, um ACME zu deaktivieren; Port 80 muss aus dem Internet erreichbar sein.",
      "ACME account email": "ACME-Konto-E-Mail",
      "Required for Let's Encrypt issuance and renewal notifications.": "Erforderlich für Let's-Encrypt-Ausstellung und Benachrichtigungen zur Erneuerung.",
      "ACME directory URL": "ACME-Verzeichnis-URL",
      "Leave empty for Let's Encrypt production; use the staging directory for testing.": "Leer lassen für Let's-Encrypt-Produktion; zum Testen das Staging-Verzeichnis verwenden.",
      "ACME email must be a valid email address.": "Die ACME-E-Mail muss eine gültige E-Mail-Adresse sein.",
      "ACME directory URL must start with http:// or https:// and contain no whitespace.": "Die ACME-Verzeichnis-URL muss mit http:// oder https:// beginnen und darf keine Leerzeichen enthalten.",
      "ACME email is required when a directory URL is set.": "Bei gesetzter Verzeichnis-URL ist eine ACME-E-Mail erforderlich.",
      "Saves the host and requests a Let's Encrypt (ACME HTTP-01) certificate for the domains above. Requires ACME email configured in Settings and port 80 reachable from the internet. An existing matching ACME certificate is reused.": "Speichert den Host und fordert ein Let's-Encrypt-(ACME-HTTP-01)-Zertifikat für die oben genannten Domains an. Erfordert in den Einstellungen konfigurierte ACME-E-Mail und Port 80 aus dem Internet erreichbar. Ein vorhandenes passendes ACME-Zertifikat wird wiederverwendet.",
      "Skip backend TLS verification (insecure)": "Backend-TLS-Prüfung überspringen (unsicher)",
      "Disables backend certificate and hostname checks. Prefer Backend CA when possible.": "Deaktiviert Zertifikat- und Hostname-Prüfung des Backends. Wenn möglich, lieber Backend-CA verwenden.",
      "Total": "Gesamt",
      "Chart legend": "Diagrammlegende",
      "IP feeds": "IP-Feeds",
      "Add IP feed": "IP-Feed hinzufügen",
      "No IP feeds configured.": "Keine IP-Feeds konfiguriert.",
      "Periodic IP/CIDR blocklists fetched in the background. The allowlist always overrides feed entries.": "Regelmäßig im Hintergrund abgerufene IP/CIDR-Sperrlisten. Die Erlaubnisliste überschreibt Feed-Einträge immer.",
      "Name": "Name",
      "Feed name": "Feed-Name",
      "Feed URL": "Feed-URL",
      "Format": "Format",
      "Refresh (hours)": "Aktualisierung (Stunden)",
      "Enabled": "Aktiviert",
      "Refresh now": "Jetzt aktualisieren",
      "Refreshing…": "Wird aktualisiert…",
      "Spamhaus DROP": "Spamhaus DROP",
      "Plain IP/CIDR list": "Einfache IP/CIDR-Liste",
      "Save settings before refreshing this feed.": "Bitte speichern Sie die Einstellungen, bevor Sie diesen Feed aktualisieren.",
      "IP feed refresh completed.": "IP-Feed-Aktualisierung abgeschlossen.",
      "Failed to refresh IP feed.": "IP-Feed konnte nicht aktualisiert werden.",
      "{count} entries": "{count} Einträge",
      "Last success": "Letzter Erfolg",
      "Active": "Aktiv",
      "Not active yet": "Noch nicht aktiv",
      "IP feed name is required.": "IP-Feed-Name ist erforderlich.",
      "IP feed URL must start with http:// or https:// and contain no whitespace.": "Die IP-Feed-URL muss mit http:// oder https:// beginnen und darf keine Leerzeichen enthalten.",
      "IP feed refresh hours must be an integer between 1 and 168.": "Die Aktualisierungsstunden des IP-Feeds müssen eine Ganzzahl zwischen 1 und 168 sein.",
      "Syslog": "Syslog",
      "Forward application and request logs to an external syslog server in addition to existing stdout/file logs, admin logs, and exports.": "Anwendungs- und Anforderungsprotokolle zusätzlich zu bestehenden stdout/Datei-Protokollen, Admin-Protokollen und Exporten an einen externen Syslog-Server weiterleiten.",
      "Enable syslog": "Syslog aktivieren",
      "Syslog is optional; existing logging remains active.": "Syslog ist optional; bestehende Protokollierung bleibt aktiv.",
      "Syslog host": "Syslog-Host",
      "Hostname or IP of the syslog server.": "Hostname oder IP des Syslog-Servers.",
      "Syslog port": "Syslog-Port",
      "UDP/TCP port (514 is standard).": "UDP/TCP-Port (514 ist Standard).",
      "Syslog protocol": "Syslog-Protokoll",
      "UDP datagrams, TCP lines, or TLS over TCP.": "UDP-Datagramme, TCP-Zeilen oder TLS über TCP.",
      "Syslog format": "Syslog-Format",
      "RFC5424 header with JSON message, or raw JSON line.": "RFC5424-Header mit JSON-Nachricht oder rohe JSON-Zeile.",
      "RFC5424 (JSON message)": "RFC5424 (JSON-Nachricht)",
      "Raw JSON line": "Rohe JSON-Zeile",
      "Syslog facility": "Syslog-Facility",
      "Syslog facility used in the PRI value.": "Im PRI-Wert verwendete Syslog-Facility.",
      "Syslog app name": "Syslog-App-Name",
      "APP-NAME value in the syslog header.": "APP-NAME-Wert im Syslog-Header.",
      "Send application logs": "Anwendungsprotokolle senden",
      "Mirror structured tracing logs to syslog.": "Strukturierte Tracing-Protokolle an Syslog spiegeln.",
      "Send request logs": "Anforderungsprotokolle senden",
      "Send structured access/request log entries to syslog.": "Strukturierte Zugriffs-/Anforderungsprotokolleinträge an Syslog senden.",
      "Skip TLS certificate verification (insecure)": "TLS-Zertifikatsprüfung überspringen (unsicher)",
      "Only for self-signed syslog TLS endpoints. Prefer a trusted certificate.": "Nur für selbstsignierte Syslog-TLS-Endpunkte. Bevorzugen Sie ein vertrauenswürdiges Zertifikat.",
      "Syslog host must be a non-empty hostname or IP without whitespace.": "Der Syslog-Host muss ein nicht leerer Hostname oder eine IP ohne Leerzeichen sein.",
      "Syslog port must be an integer between 1 and 65535.": "Der Syslog-Port muss eine Ganzzahl zwischen 1 und 65535 sein.",
      "Syslog app name must be 1-48 ASCII letters, digits, '.', '_' or '-'.": "Der Syslog-App-Name muss 1-48 ASCII-Buchstaben, Ziffern, '.', '_' oder '-' sein.",
      "ICAP": "ICAP",
      "Send requests/responses to an external ICAP server (REQMOD/RESPMOD) for content inspection. The built-in ICAP server listener is enabled with the bootstrap config.json icap.listen option.": "Sendet Anfragen/Antworten zur Inhaltsprüfung an einen externen ICAP-Server (REQMOD/RESPMOD). Der integrierte ICAP-Server-Listener wird über die Bootstrap-Option config.json icap.listen aktiviert.",
      "Enable ICAP client": "ICAP-Client aktivieren",
      "Optional; existing local WAF and response inspection stay active.": "Optional; bestehende lokale WAF- und Antwortprüfung bleiben aktiv.",
      "ICAP server host": "ICAP-Server-Host",
      "Hostname or IP of the ICAP server.": "Hostname oder IP des ICAP-Servers.",
      "ICAP server port": "ICAP-Server-Port",
      "ICAP TCP port (1344 is standard).": "ICAP-TCP-Port (1344 ist Standard).",
      "ICAP timeout (ms)": "ICAP-Timeout (ms)",
      "Request timeout in milliseconds (100–60000).": "Anforderungs-Timeout in Millisekunden (100–60000).",
      "REQMOD service path": "REQMOD-Servicepfad",
      "ICAP URI path used for request modification.": "Für die Anforderungsänderung verwendeter ICAP-URI-Pfad.",
      "RESPMOD service path": "RESPMOD-Servicepfad",
      "ICAP URI path used for response modification.": "Für die Antwortänderung verwendeter ICAP-URI-Pfad.",
      "Max ICAP body (bytes)": "Max. ICAP-Body (Bytes)",
      "Bodies larger than this are not sent to ICAP (1024–67108864).": "Größere Bodies werden nicht an ICAP gesendet (1024–67108864).",
      "REQMOD (request inspection)": "REQMOD (Anforderungsprüfung)",
      "Inspect requests through the ICAP server before forwarding.": "Anfragen vor der Weiterleitung über den ICAP-Server prüfen.",
      "RESPMOD (response inspection)": "RESPMOD (Antwortprüfung)",
      "Inspect response bodies through the ICAP server.": "Antwort-Bodies über den ICAP-Server prüfen.",
      "Fail open on ICAP errors": "Bei ICAP-Fehlern weiterlaufen (Fail-Open)",
      "If ICAP is unreachable/errors, continue normally instead of returning 503.": "Wenn ICAP nicht erreichbar ist oder Fehler auftreten, normal weiterlaufen statt 503 zurückzugeben.",
      "ICAP host must be a non-empty hostname or IP without whitespace.": "Der ICAP-Host muss ein nicht leerer Hostname oder eine IP ohne Leerzeichen sein.",
      "ICAP port must be an integer between 1 and 65535.": "Der ICAP-Port muss eine Ganzzahl zwischen 1 und 65535 sein.",
      "ICAP timeout must be an integer between 100 and 60000 ms.": "Der ICAP-Timeout muss eine Ganzzahl zwischen 100 und 60000 ms sein.",
      "ICAP max body must be between 1024 and 67108864 bytes.": "Der max. ICAP-Body muss zwischen 1024 und 67108864 Bytes liegen.",
      "REQMOD service path must start with '/' and contain no whitespace.": "Der REQMOD-Servicepfad muss mit '/' beginnen und darf keine Leerzeichen enthalten.",
      "RESPMOD service path must start with '/' and contain no whitespace.": "Der RESPMOD-Servicepfad muss mit '/' beginnen und darf keine Leerzeichen enthalten.",
      "Load Balancing": "Lastverteilung",
      "Health Checks": "Health-Checks",
      "Connection Pooling": "Verbindungspool",
      "Rate Limiting": "Ratenbegrenzung",
      "Traffic": "Datenverkehr",
      "Inspect upstream pools and edit round-robin/failover targets and pool timeouts per host.": "Upstream-Pools prüfen und Round-Robin-/Failover-Ziele sowie Pool-Timeouts pro Host bearbeiten.",
      "Loading load balancing…": "Lastverteilung wird geladen…",
      "Failed to load load balancing.": "Lastverteilung konnte nicht geladen werden.",
      "Upstream pools": "Upstream-Pools",
      "Add a proxy host first, then configure its upstream pool here.": "Fügen Sie zuerst einen Proxy-Host hinzu und konfigurieren Sie dann hier seinen Upstream-Pool.",
      "Pool": "Pool",
      "Algorithm": "Algorithmus",
      "Upstreams / health": "Upstreams / Zustand",
      "default": "Standard",
      "round-robin + failover": "Round-Robin + Failover",
      "Edit pool": "Pool bearbeiten",
      "↳ path route": "↳ Pfadroute",
      "Edit in Proxy Hosts": "In Proxy-Hosts bearbeiten",
      "Edit upstream pool": "Upstream-Pool bearbeiten",
      "Requests use round-robin over healthy upstreams with failover to the next untried endpoint.": "Anfragen werden per Round-Robin über gesunde Upstreams verteilt und bei Fehler auf den nächsten noch nicht versuchten Endpunkt umgeschaltet.",
      "Primary upstream": "Primärer Upstream",
      "One target per line; leave empty to use only the primary upstream.": "Ein Ziel pro Zeile; leer lassen, um nur den primären Upstream zu nutzen.",
      "Load balancing settings saved.": "Lastverteilungs-Einstellungen gespeichert.",
      "Failed to save load balancing settings.": "Lastverteilungs-Einstellungen konnten nicht gespeichert werden.",
      "Save pool": "Pool speichern",
      "View live upstream health and configure TCP/HTTP health probes per host.": "Live-Upstream-Zustand ansehen und TCP-/HTTP-Health-Checks pro Host konfigurieren.",
      "Loading health checks…": "Health-Checks werden geladen…",
      "Failed to load health checks.": "Health-Checks konnten nicht geladen werden.",
      "Health checks": "Health-Checks",
      "Interval": "Intervall",
      "Probe": "Prüfung",
      "Endpoint health": "Endpunkt-Zustand",
      "TCP connect": "TCP-Verbindung",
      "Edit checks": "Prüfungen bearbeiten",
      "Edit health checks": "Health-Checks bearbeiten",
      "Positive integer seconds, or empty to disable.": "Positive Ganzzahl in Sekunden oder leer zum Deaktivieren.",
      "Leave interval empty to disable active probing (multi-upstream hosts default to 10s). Leave HTTP path empty for TCP connect probes.": "Intervall leer lassen, um aktive Prüfungen zu deaktivieren (Hosts mit mehreren Upstreams nutzen standardmäßig 10 s). HTTP-Pfad leer lassen für TCP-Verbindungsprüfungen.",
      "HTTP GET path, e.g. /healthz.": "HTTP-GET-Pfad, z. B. /healthz.",
      "Expected status": "Erwarteter Status",
      "Optional single HTTP status code (100–599).": "Optionaler einzelner HTTP-Statuscode (100–599).",
      "Host header": "Host-Header",
      "Optional Host override for the probe.": "Optionale Host-Überschreibung für die Prüfung.",
      "Health check interval must be a positive integer or left empty.": "Das Health-Check-Intervall muss eine positive Ganzzahl sein oder leer bleiben.",
      "Expected status must be between 100 and 599 or left empty.": "Der erwartete Status muss zwischen 100 und 599 liegen oder leer bleiben.",
      "Host header must not contain whitespace.": "Der Host-Header darf keine Leerzeichen enthalten.",
      "Health check settings saved.": "Health-Check-Einstellungen gespeichert.",
      "Failed to save health check settings.": "Health-Check-Einstellungen konnten nicht gespeichert werden.",
      "Save health checks": "Health-Checks speichern",
      "Tune Pingora's built-in upstream connection reuse and TCP keepalive settings.": "Pingoras integrierte Upstream-Verbindungswiederverwendung und TCP-Keepalive-Einstellungen anpassen.",
      "Loading connection pool settings…": "Verbindungspool-Einstellungen werden geladen…",
      "Failed to load connection pool settings.": "Verbindungspool-Einstellungen konnten nicht geladen werden.",
      "Upstream connection pool": "Upstream-Verbindungspool",
      "Pingora automatically pools and reuses upstream HTTP connections. Empty fields keep Pingora defaults; these values apply globally to upstream peers.": "Pingora bündelt und wiederverwendet Upstream-HTTP-Verbindungen automatisch. Leere Felder behalten Pingora-Standardwerte; diese Werte gelten global für Upstream-Peers.",
      "Pool idle timeout (s)": "Pool-Leerlauf-Timeout (s)",
      "Seconds an idle upstream connection stays in the reuse pool before closing (empty = Pingora default).": "Sekunden, die eine inaktive Upstream-Verbindung vor dem Schließen im Wiederverwendungspool bleibt (leer = Pingora-Standard).",
      "TCP keepalive idle (s)": "TCP-Keepalive-Leerlauf (s)",
      "Enable TCP keepalive after this idle time (empty disables keepalive).": "TCP-Keepalive nach dieser Leerlaufzeit aktivieren (leer deaktiviert Keepalive).",
      "TCP keepalive interval (s)": "TCP-Keepalive-Intervall (s)",
      "Seconds between keepalive probes (defaults to idle time).": "Sekunden zwischen Keepalive-Prüfungen (Standard: Leerlaufzeit).",
      "TCP keepalive count": "TCP-Keepalive-Anzahl",
      "Probes before closing (default 3).": "Prüfungen vor dem Schließen (Standard 3).",
      "Save pool settings": "Pool-Einstellungen speichern",
      "{label} must be an integer between 1 and {max}, or empty.": "{label} muss eine Ganzzahl zwischen 1 und {max} sein oder leer bleiben.",
      "Connection pool settings saved.": "Verbindungspool-Einstellungen gespeichert.",
      "Failed to save connection pool settings.": "Verbindungspool-Einstellungen konnten nicht gespeichert werden.",
      "TCP keepalive idle must be set when interval is configured.": "Die TCP-Keepalive-Leerlaufzeit muss gesetzt sein, wenn ein Intervall konfiguriert ist.",
      "Configure fast per-client-IP and per-path rate limits. IP allowlist/blocklist stays in Settings.": "Schnelle Ratenbegrenzung pro Client-IP und pro Pfad konfigurieren. IP-Erlaubnis-/Sperrliste bleibt in den Einstellungen.",
      "Loading rate limiting settings…": "Ratenbegrenzungs-Einstellungen werden geladen…",
      "Failed to load rate limiting settings.": "Ratenbegrenzungs-Einstellungen konnten nicht geladen werden.",
      "Rate limiting": "Ratenbegrenzung",
      "GCRA rate limiting runs before WAF/upstream using fixed memory. Allowlisted IPs bypass all limits.": "Die GCRA-Ratenbegrenzung läuft vor WAF/Upstream mit festem Speicher. Erlaubte IPs umgehen alle Limits.",
      "Per client IP": "Pro Client-IP",
      "Sustained limit for one client IP.": "Dauerhaftes Limit für eine Client-IP.",
      "Allowed short burst; empty = same as RPS.": "Erlaubter kurzer Burst; leer = wie RPS.",
      "Per path / per URI": "Pro Pfad / URI",
      "Limit keyed by client IP + host + path; empty disables.": "Limit nach Client-IP + Host + Pfad; leer deaktiviert.",
      "Burst for per-URI limit; empty = same as per-URI RPS.": "Burst für das Limit pro URI; leer = wie RPS pro URI.",
      "Save rate limits": "Ratenlimits speichern",
      "Rate limit settings saved.": "Ratenbegrenzungs-Einstellungen gespeichert.",
      "Failed to save rate limits.": "Ratenlimits konnten nicht gespeichert werden.",
      "WAF rule engine, IP access control, TLS, integrations and security settings. Changes apply live.": "WAF-Regelengine, IP-Zugriffskontrolle, TLS, Integrationen und Sicherheitseinstellungen. Änderungen gelten sofort.",
      "Weight for upstream '{line}' must be an integer between 1 and 1000.": "Das Gewicht für Upstream '{line}' muss eine Ganzzahl zwischen 1 und 1000 sein.",
      "Additional upstream '{line}' must be in host:port format with port 1–65535 (optional @weight).": "Zusätzlicher Upstream '{line}' muss im Format host:port mit Port 1–65535 sein (optional @weight).",
      "Additional upstreams (host:port@weight)": "Zusätzliche Upstreams (host:port@weight)",
      "Comma separated host:port or host:port@weight (weight 1–1000).": "Kommagetrennt host:port oder host:port@weight (Gewicht 1–1000).",
      "Weight": "Gewicht",
      "Primary upstream weight (1–1000).": "Gewicht des primären Upstreams (1–1000).",
      "Path route upstream weight must be an integer between 1 and 1000.": "Das Upstream-Gewicht der Pfadroute muss eine Ganzzahl zwischen 1 und 1000 sein.",
      "Requests use smooth weighted round-robin over healthy upstreams with failover to the next untried endpoint.": "Anfragen werden per smoothem gewichtetem Round-Robin über gesunde Upstreams verteilt und bei Fehler auf den nächsten noch nicht versuchten Endpunkt umgeschaltet.",
      "Primary weight": "Primärgewicht",
      "Integer 1–1000 (default 1).": "Ganzzahl 1–1000 (Standard 1).",
      "One target per line: host:port or host:port@weight (weight 1–1000).": "Ein Ziel pro Zeile: host:port oder host:port@weight (Gewicht 1–1000).",
      "Primary weight must be an integer between 1 and 1000.": "Das Primärgewicht muss eine Ganzzahl zwischen 1 und 1000 sein.",
      "weighted round-robin + failover": "gewichtetes Round-Robin + Failover",
      "Trap paths (one per line)": "Fallen-Pfade (eine pro Zeile)",
      "Paths that are immediately routed to the honeypot when requested (for example /.env or /.git/config).": "Pfade, die bei Anfrage sofort zum Honeypot geleitet werden (z. B. /.env oder /.git/config).",
      "Automatically blacklist honeypot hits": "Honeypot-Treffer automatisch sperren",
      "Adds the client IP to an in-memory ban list when it triggers the honeypot.": "Fügt die Client-IP zu einer In-Memory-Sperrliste hinzu, wenn sie den Honeypot auslöst.",
      "Blacklist TTL (seconds)": "Sperrlisten-TTL (Sekunden)",
      "Leave empty for a permanent ban until restart (1–2592000 seconds when set).": "Leer lassen für eine dauerhafte Sperre bis zum Neustart (1–2592000 Sekunden, wenn gesetzt).",
      "Honeypot trap paths must be at most 64 entries.": "Honeypot-Fallenpfade dürfen höchstens 64 Einträge enthalten.",
      "Honeypot trap path '{line}' must start with '/' and contain no whitespace, query, or fragment.": "Honeypot-Fallenpfad '{line}' muss mit '/' beginnen und darf keine Leerzeichen, Abfrage oder Fragment enthalten.",
      "Honeypot blacklist TTL must be an integer between 1 and 2592000 seconds or left empty.": "Die Honeypot-Sperrlisten-TTL muss eine Ganzzahl zwischen 1 und 2592000 Sekunden sein oder leer bleiben.",
      "Paranoia level": "Paranoia-Stufe",
      "Higher levels enable stricter imported CRS rules (1–4).": "Höhere Stufen aktivieren strengere importierte CRS-Regeln (1–4).",
      "Paranoia level must be an integer between 1 and 4.": "Die Paranoia-Stufe muss eine Ganzzahl zwischen 1 und 4 sein.",
      "Rule row {row}: paranoia level must be between 1 and 4.": "Regelzeile {row}: Die Paranoia-Stufe muss zwischen 1 und 4 liegen.",
      "PL": "PL",
      "Transforms": "Transformationen",
      "Import OWASP CRS rules": "OWASP-CRS-Regeln importieren",
      "CRS SecRule content": "CRS-SecRule-Inhalt",
      "Paste ModSecurity/CRS SecRule lines to import. Chained rules, @detectSQLi/@detectXSS, and unsupported variables are reported as skipped.": "Fügen Sie ModSecurity/CRS-SecRule-Zeilen zum Importieren ein. Verkettete Regeln, @detectSQLi/@detectXSS und nicht unterstützte Variablen werden als übersprungen gemeldet.",
      "Import CRS rules": "CRS-Regeln importieren",
      "Importing…": "Wird importiert…",
      "Paste CRS SecRule lines to import.": "Fügen Sie zu importierende CRS-SecRule-Zeilen ein.",
      "Failed to import CRS rules.": "CRS-Regeln konnten nicht importiert werden.",
      "Imported {added} rules ({skipped} lines skipped{dupes}). Review and save settings to apply.": "{added} Regeln importiert ({skipped} Zeilen übersprungen{dupes}). Prüfen und Einstellungen zum Anwenden speichern.",
      "Upstream HTTP/2 (gRPC/h2c)": "Upstream-HTTP/2 (gRPC/h2c)",
      "Use HTTP/2 to the upstream pool (strict h2 for gRPC; TLS uses ALPN h2).": "Verwendet HTTP/2 zum Upstream-Pool (strenges h2 für gRPC; TLS nutzt ALPN h2).",
      "Route suspicious or WAF-blocked traffic to an external decoy or the built-in honeypot server.": "Leiten Sie verdächtigen oder von der WAF blockierten Verkehr zu einem externen Decoy oder dem integrierten Honeypot-Server.",
      "Built-in honeypot server": "Integrierter Honeypot-Server",
      "Honeypot settings saved.": "Honeypot-Einstellungen gespeichert.",
      "Failed to save honeypot settings.": "Honeypot-Einstellungen konnten nicht gespeichert werden.",
      "Failed to load honeypot settings.": "Honeypot-Einstellungen konnten nicht geladen werden.",
      "Loading honeypot…": "Honeypot wird geladen…",
      "Server status": "Serverstatus",
      "Running": "Läuft",
      "Stopped": "Gestoppt",
      "Error": "Fehler",
      "Listen": "Listen-Adresse",
      "Hits": "Treffer",
      "Last hit": "Letzter Treffer",
      "Never": "Nie",
      "Refresh status": "Status aktualisieren",
      "Honeypot target": "Honeypot-Ziel",
      "Use built-in decoy server as honeypot target": "Integrierten Decoy-Server als Honeypot-Ziel verwenden",
      "Route honeypot traffic to the embedded decoy listener instead of an external server.": "Leitet Honeypot-Verkehr anstelle eines externen Servers an den integrierten Decoy-Listener.",
      "Run built-in honeypot server": "Integrierten Honeypot-Server ausführen",
      "Start/stop the built-in decoy listener. Changes apply live when settings are saved.": "Startet/stoppt den integrierten Decoy-Listener. Änderungen werden beim Speichern live angewendet.",
      "Bind address IP:port. Prefer 127.0.0.1; use 0.0.0.0 only behind a firewall.": "Bind-Adresse IP:port. Bevorzugen Sie 127.0.0.1; verwenden Sie 0.0.0.0 nur hinter einer Firewall.",
      "Listen address": "Listen-Adresse",
      "Listen address must be in IP:port format (e.g. 127.0.0.1:9999).": "Die Listen-Adresse muss im Format IP:port sein (z. B. 127.0.0.1:9999).",
      "Built-in decoy target requires the built-in honeypot server to be enabled.": "Das integrierte Decoy-Ziel erfordert einen aktivierten integrierten Honeypot-Server.",
      "External decoy target": "Externes Decoy-Ziel",
      "Save honeypot settings": "Honeypot-Einstellungen speichern",
      "Failed to load honeypot status.": "Honeypot-Status konnte nicht geladen werden.",
      "Host type": "Host-Typ",
      "Reverse proxy": "Reverse-Proxy",
      "HTTP redirect": "HTTP-Weiterleitung",
      "404 Not Found": "404 Nicht gefunden",
      "Choose whether this host proxies to an upstream, issues an HTTP redirect, or returns 404.": "Wählen Sie, ob dieser Host an ein Upstream weiterleitet, eine HTTP-Weiterleitung ausgibt oder 404 zurückgibt.",
      "Force HTTPS redirect": "HTTPS-Weiterleitung erzwingen",
      "Redirect plain HTTP requests to HTTPS using the configured redirect status.": "Leitet Klartext-HTTP-Anfragen mit dem konfigurierten Statuscode auf HTTPS um.",
      "Redirect target URL": "Weiterleitungs-Ziel-URL",
      "Destination starting with http:// or https://.": "Zielbeginn mit http:// oder https://.",
      "Redirect status": "Weiterleitungsstatus",
      "301 Moved Permanently": "301 Dauerhaft verschoben",
      "302 Found (temporary)": "302 Gefunden (temporär)",
      "307 Temporary Redirect": "307 Temporäre Weiterleitung",
      "308 Permanent Redirect": "308 Permanente Weiterleitung",
      "Preserve request path and query string": "Anfragepfad und Query-String beibehalten",
      "Append the original path and query string to the redirect target URL.": "Hängt den ursprünglichen Pfad und Query-String an die Weiterleitungs-URL an.",
      "Upstream Host header": "Upstream-Host-Header",
      "Optional override sent to the upstream. Use $upstream to forward the selected backend host:port.": "Optionale Überschreibung für das Upstream. Verwenden Sie $upstream für das gewählte Backend host:port.",
      "Load balancing algorithm": "Load-Balancing-Algorithmus",
      "Weighted round-robin": "Gewichtetes Round-Robin",
      "Least connections": "Wenigste Verbindungen",
      "IP hash (sticky)": "IP-Hash (sticky)",
      "Passive max fails": "Passive max. Fehler",
      "Eject an endpoint after consecutive 502/503/504 responses (leave empty to disable).": "Endpunkt nach aufeinanderfolgenden 502/503/504-Antworten auswerfen (leer = deaktiviert).",
      "Passive fail timeout (s)": "Passives Fehler-Timeout (s)",
      "Seconds before an ejected endpoint is tried again (default 30).": "Sekunden, bevor ein ausgeworfener Endpunkt erneut versucht wird (Standard 30).",
      "Additional upstreams (host:port@weight, one per line)": "Zusätzliche Upstreams (host:port@Gewicht, eins pro Zeile)",
      "Optional failover/load-balanced backend targets (weight 1–1000).": "Optionale Failover-/Load-Balancing-Ziele (Gewicht 1–1000).",
      "Health check interval (s)": "Health-Check-Intervall (s)",
      "HTTP health check path": "HTTP-Health-Check-Pfad",
      "HTTP health check status": "HTTP-Health-Check-Status",
      "HTTP health check Host header": "HTTP-Health-Check-Host-Header",
      "Upstream pool & health checks": "Upstream-Pool & Health-Checks",
      "Strip matched prefix": "Übereinstimmendes Präfix entfernen",
      "Remove the matched path prefix before forwarding to the upstream.": "Entfernt das übereinstimmende Pfadpräfix vor der Weiterleitung an das Upstream.",
      "Rewrite prefix": "Präfix umschreiben",
      "Optional prefix prepended to the forwarded path (e.g. /v2). Enable 'Strip matched prefix' to replace the matched prefix.": "Optionales Präfix, das dem weitergeleiteten Pfad vorangestellt wird (z. B. /v2). Aktivieren Sie 'Übereinstimmendes Präfix entfernen', um es zu ersetzen.",
      "Configure custom request & response headers": "Benutzerdefinierte Anfrage- und Antwort-Header konfigurieren",
      "Add or remove headers forwarded to the backend or returned to the client.": "Fügt Header für das Backend oder den Client hinzu oder entfernt sie.",
      "Set request headers (Name: Value, one per line)": "Anfrage-Header setzen (Name: Wert, eins pro Zeile)",
      "Remove request headers (one name per line)": "Anfrage-Header entfernen (ein Name pro Zeile)",
      "Set response headers (Name: Value, one per line)": "Antwort-Header setzen (Name: Wert, eins pro Zeile)",
      "Remove response headers (one name per line)": "Antwort-Header entfernen (ein Name pro Zeile)",
      "Enable CORS": "CORS aktivieren",
      "Handle CORS headers and OPTIONS preflight requests for this host.": "CORS-Header und OPTIONS-Preflight-Anfragen für diesen Host verwalten.",
      "Allowed origins (one per line)": "Erlaubte Origins (eins pro Zeile)",
      "Use exact origins like https://app.example.com or * (without credentials).": "Genaue Origins wie https://app.example.com oder * (ohne Anmeldedaten) verwenden.",
      "Allowed methods": "Erlaubte Methoden",
      "Allowed headers (comma or newline separated)": "Erlaubte Header (durch Komma oder Zeilenumbruch getrennt)",
      "Expose headers (comma or newline separated)": "Freigegebene Header (durch Komma oder Zeilenumbruch getrennt)",
      "Allow credentials": "Anmeldedaten erlauben",
      "Cannot be combined with * in allowed origins.": "Darf nicht mit * in den erlaubten Origins kombiniert werden.",
      "Preflight max age (s)": "Preflight-Max-Age (s)",
      "Redirect target URL must start with http:// or https:// and contain no whitespace.": "Die Weiterleitungs-URL muss mit http:// oder https:// beginnen und darf keine Leerzeichen enthalten.",
      "Upstream Host header must not contain whitespace.": "Der Upstream-Host-Header darf keine Leerzeichen enthalten.",
      "Path route rewrite prefix must start with '/' and contain no whitespace, '?' or '#'.": "Das Rewrite-Präfix muss mit '/' beginnen und darf keine Leerzeichen, '?' oder '#' enthalten.",
      "Enter at least one allowed CORS origin.": "Geben Sie mindestens ein erlaubtes CORS-Origin ein.",
      "CORS allow credentials cannot be combined with wildcard '*' origin.": "CORS-Anmeldedaten dürfen nicht mit Wildcard '*' kombiniert werden.",
      "CORS preflight max age must be a non-negative integer or left empty.": "CORS-Preflight-Max-Age muss eine nicht-negative Ganzzahl sein oder leer bleiben.",
      "Header rule must be in 'Name: Value' format.": "Header-Regel muss im Format 'Name: Wert' sein.",
      "Invalid header name.": "Ungültiger Header-Name.",
      "Response compression": "Antwortkomprimierung",
      "Enable on-the-fly response compression": "On-the-fly-Antwortkomprimierung aktivieren",
      "Compress matching response bodies with Brotli or Gzip based on Accept-Encoding.": "Komprimiert passende Antwortkörper anhand von Accept-Encoding mit Brotli oder Gzip.",
      "Enable Gzip": "Gzip aktivieren",
      "Enable Brotli": "Brotli aktivieren",
      "Minimum response size (bytes)": "Minimale Antwortgröße (Bytes)",
      "Responses smaller than this threshold are sent uncompressed (default 1024).": "Antworten unter diesem Schwellenwert werden unkomprimiert gesendet (Standard 1024).",
      "Compressible content types (one per line)": "Komprimierbare Inhaltstypen (eins pro Zeile)",
      "Prefixes like text/ or exact media types like application/json.": "Präfixe wie text/ oder genaue Medientypen wie application/json.",
      "Compression minimum size must be a non-negative integer.": "Die minimale Komprimierungsgröße muss eine nicht-negative Ganzzahl sein.",
      "Invalid content type in compression list.": "Ungültiger Inhaltstyp in der Komprimierungsliste.",
      "Redirect": "Weiterleitung",
      "404": "404",
      "SSRF Protection": "SSRF-Schutz",
      "XML External Entity (XXE)": "XML External Entity (XXE)",
      "Template Injection (SSTI)": "Template-Injection (SSTI)",
      "JNDI / Log4Shell": "JNDI / Log4Shell",
      "NoSQL Injection": "NoSQL-Injection",
      "Protocol Anomalies": "Protokoll-Anomalien",
      "Inspect multipart/form-data fields & filenames (skips binary uploads)": "multipart/form-data-Felder & Dateinamen prüfen (überspringt Binär-Uploads)",
      "Scans form field names, values, and filenames while skipping binary file payloads.": "Prüft Formularfeldnamen, Werte und Dateinamen, während binäre Dateiinhalte übersprungen werden.",
      "Reload GeoIP database": "GeoIP-Datenbank neu laden",
      "GeoIP database reloaded.": "GeoIP-Datenbank neu geladen.",
      "No GeoIP database path configured.": "Kein GeoIP-Datenbankpfad konfiguriert.",
      "Failed to reload GeoIP database.": "GeoIP-Datenbank konnte nicht neu geladen werden.",
      "Challenge provider": "Challenge-Anbieter",
      "Built-in Proof-of-Work": "Integriertes Proof-of-Work",
      "Cloudflare Turnstile": "Cloudflare Turnstile",
      "hCaptcha": "hCaptcha",
      "Site key": "Website-Schlüssel",
      "Secret key": "Geheimer Schlüssel",
      "Saved secret key is hidden. Enter a new value to replace it.": "Gespeicherter geheimer Schlüssel ist verborgen. Neuen Wert eingeben, um ihn zu ersetzen.",
      "Clear saved secret key": "Gespeicherten geheimen Schlüssel löschen",
      "Challenge site key is required for CAPTCHA providers.": "Für CAPTCHA-Anbieter ist ein Website-Schlüssel erforderlich.",
      "Challenge secret key is required for CAPTCHA providers.": "Für CAPTCHA-Anbieter ist ein geheimer Schlüssel erforderlich.",
      "Built-in response leak rules": "Integrierte Antwort-Leak-Regeln",
      "Credit card numbers (Luhn)": "Kreditkartennummern (Luhn)",
      "API keys & JWTs": "API-Schlüssel & JWTs",
      "Private keys (PEM)": "Private Schlüssel (PEM)",
      "Stack traces": "Stack-Traces",
      "Database errors": "Datenbankfehler",
      "Custom leak patterns (id | name | regex, one per line)": "Eigene Leak-Muster (id | name | regex, eins pro Zeile)",
      "Each custom regex is masked in place (or logged in Monitor mode).": "Jedes eigene Regex wird direkt maskiert (oder im Monitor-Modus protokolliert).",
      "Custom leak rule must be in 'id | name | regex' format.": "Eigene Leak-Regel muss im Format 'id | name | regex' sein.",
      "Client fingerprinting (JA4H / TLS)": "Client-Fingerprinting (JA4H / TLS)",
      "Enable client fingerprint policy": "Client-Fingerprint-Richtlinie aktivieren",
      "Block or challenge clients matching configured JA4H HTTP or TLS profiles.": "Blockiert oder prüft Clients mit konfigurierten JA4H-HTTP- oder TLS-Profilen.",
      "Blocked JA4H fingerprints (one per line)": "Blockierte JA4H-Fingerprints (eins pro Zeile)",
      "Challenged JA4H fingerprints (one per line)": "Geprüfte JA4H-Fingerprints (eins pro Zeile)",
      "Blocked TLS profiles (one per line)": "Blockierte TLS-Profile (eins pro Zeile)",
      "Scoped rate-limit rules": "Bereichsbezogene Rate-Limit-Regeln",
      "Add scoped rule": "Regel hinzufügen",
      "No scoped rate-limit rules configured.": "Keine bereichsbezogenen Rate-Limit-Regeln konfiguriert.",
      "Rule ID": "Regel-ID",
      "Rule name": "Regelname",
      "Host (optional, supports *.domain)": "Host (optional, unterstützt *.domain)",
      "Path prefix (optional)": "Pfadpräfix (optional)",
      "Methods (comma separated, empty = all)": "Methoden (kommagetrennt, leer = alle)",
      "Action": "Aktion",
      "Return 429": "429 zurückgeben",
      "Serve challenge": "Challenge ausliefern",
      "Temporarily ban": "Temporär sperren",
      "Ban TTL (s)": "Sperrdauer (s)",
      "Login brute-force protection": "Login-Brute-Force-Schutz",
      "Add brute-force rule": "Brute-Force-Regel hinzufügen",
      "No brute-force rules configured.": "Keine Brute-Force-Regeln konfiguriert.",
      "Status codes (comma separated)": "Statuscodes (kommagetrennt)",
      "Max failures": "Max. Fehler",
      "Window (s)": "Zeitfenster (s)",
      "Scoped rule ID is required.": "Regel-ID ist erforderlich.",
      "Scoped rule RPS must be a positive integer.": "RPS muss eine positive Ganzzahl sein.",
      "Brute-force rule ID and path prefix starting with '/' are required.": "Brute-Force-Regel-ID und Pfadpräfix mit '/' sind erforderlich.",
      "Brute-force max failures, window, and ban TTL must be positive integers.": "Max. Fehler, Zeitfenster und Sperrdauer müssen positive Ganzzahlen sein.",
      "Dropped log / syslog": "Verworfene Logs / Syslog",
      "disk / queue / errors": "Festplatte / Warteschlange / Fehler",
      "Expiring soon": "Läuft bald ab",
      "Expired": "Abgelaufen",
      "Operations & Security": "Betrieb & Sicherheit",
      "WAF dry-run rule tester": "WAF-Dry-Run-Regeltester",
      "Test a synthetic HTTP request against the live WAF without logging, alerting, or banning.": "Testen Sie eine synthetische HTTP-Anfrage gegen das Live-WAF ohne Protokollierung, Warnung oder Sperre.",
      "Run WAF test": "WAF-Test ausführen",
      "Method": "Methode",
      "Query string": "Query-String",
      "Headers (Name: Value, one per line)": "Header (Name: Wert, eins pro Zeile)",
      "Content-Type": "Content-Type",
      "Request body": "Anfragekörper",
      "Change admin password": "Admin-Passwort ändern",
      "Revokes all other active sessions after saving.": "Beendet nach dem Speichern alle anderen aktiven Sitzungen.",
      "Current password": "Aktuelles Passwort",
      "New password": "Neues Passwort",
      "Confirm new password": "Neues Passwort bestätigen",
      "Update password": "Passwort aktualisieren",
      "New passwords do not match.": "Die neuen Passwörter stimmen nicht überein.",
      "Password updated and other sessions revoked.": "Passwort aktualisiert und andere Sitzungen beendet.",
      "Config backup & restore": "Konfiguration sichern & wiederherstellen",
      "Download a sanitized JSON backup (secrets redacted) or restore hosts and settings while preserving existing secrets, admin account, and certificates.": "Laden Sie ein bereinigtes JSON-Backup herunter oder stellen Sie Hosts und Einstellungen wieder her, wobei vorhandene Geheimnisse, Admin-Konto und Zertifikate erhalten bleiben.",
      "Download backup (JSON)": "Backup herunterladen (JSON)",
      "Backup JSON payload": "Backup-JSON-Inhalt",
      "Restore configuration": "Konfiguration wiederherstellen",
      "Replace current hosts and settings with the pasted backup? Admin account, certificates, and omitted secrets will be preserved.": "Aktuelle Hosts und Einstellungen durch das eingefügte Backup ersetzen? Admin-Konto, Zertifikate und fehlende Geheimnisse bleiben erhalten.",
      "Configuration restored.": "Konfiguration wiederhergestellt.",
      "Invalid JSON backup payload.": "Ungültiges JSON-Backup.",
      "Admin audit log": "Admin-Audit-Protokoll",
      "No audit entries yet.": "Noch keine Audit-Einträge.",
      "User": "Benutzer",
      "Target": "Ziel",
      "Detail": "Detail",
      "Failed to load audit log.": "Audit-Protokoll konnte nicht geladen werden.",
      "Failed to run WAF test.": "WAF-Test konnte nicht ausgeführt werden."
    }
  };

  const SUPPORTED_LANGS = ["tr", "en", "de"];

  function detectLanguage() {
    try {
      const saved = localStorage.getItem("rwaf.lang");
      if (saved && SUPPORTED_LANGS.includes(saved)) return saved;
    } catch (err) {
      /* storage may be unavailable */
    }
    const nav =
      typeof navigator !== "undefined"
        ? navigator.language || (Array.isArray(navigator.languages) ? navigator.languages[0] : "")
        : "";
    const lower = String(nav || "").toLowerCase();
    if (lower.startsWith("tr")) return "tr";
    if (lower.startsWith("de")) return "de";
    return "en";
  }

  function t(text) {
    if (typeof text !== "string" || !text) return text;
    if (state && state.lang === "en") return text;
    const table = I18N[state ? state.lang : "en"];
    if (table && Object.prototype.hasOwnProperty.call(table, text)) return table[text];
    return text;
  }

  function tf(text, vars) {
    let out = t(text);
    if (vars) {
      for (const [key, value] of Object.entries(vars)) {
        out = out.split(`{${key}}`).join(String(value));
      }
    }
    return out;
  }

  function setLanguage(lang) {
    if (!SUPPORTED_LANGS.includes(lang)) return;
    state.lang = lang;
    try {
      localStorage.setItem("rwaf.lang", lang);
    } catch (err) {
      /* storage may be unavailable */
    }
    applyStaticI18n();
    syncLanguageSelectors();
    if (dom.shell && !dom.shell.hidden) {
      navigate(state.view);
    } else if (dom.auth && !dom.auth.hidden) {
      showAuth(state.authMode);
    } else if (dom.boot && !dom.boot.hidden) {
      dom.bootText.textContent = t("Initializing console…");
    }
  }

  function syncLanguageSelectors() {
    document.querySelectorAll("[data-lang-select]").forEach((select) => {
      select.value = state.lang;
    });
  }

  function applyStaticI18n() {
    document.documentElement.lang = state.lang;
    document.title = t("rwaf — Admin Console");
    document.querySelectorAll("[data-i18n]").forEach((node) => {
      const key = node.getAttribute("data-i18n");
      if (key) node.textContent = t(key);
    });
    document.querySelectorAll("[data-i18n-title]").forEach((node) => {
      const key = node.getAttribute("data-i18n-title");
      if (key) node.setAttribute("title", t(key));
    });
    document.querySelectorAll("[data-i18n-aria-label]").forEach((node) => {
      const key = node.getAttribute("data-i18n-aria-label");
      if (key) node.setAttribute("aria-label", t(key));
    });
  }

  const state = {
    csrfToken: "",
    username: "",
    version: "",
    view: "dashboard",
    renderSeq: 0,
    hosts: [],
    certs: [],
    settings: null,
    lang: detectLanguage(),
    authMode: "login",
  };

  const dom = {
    boot: document.getElementById("boot-screen"),
    bootText: document.getElementById("boot-text"),
    bootError: document.getElementById("boot-error"),
    bootActions: document.getElementById("boot-actions"),
    auth: document.getElementById("auth-screen"),
    authHeading: document.getElementById("auth-heading"),
    authSub: document.getElementById("auth-sub"),
    authError: document.getElementById("auth-error"),
    setupForm: document.getElementById("setup-form"),
    setupValidation: document.getElementById("setup-validation"),
    loginForm: document.getElementById("login-form"),
    shell: document.getElementById("shell"),
    versionLabel: document.getElementById("version-label"),
    userLabel: document.getElementById("user-label"),
    logoutBtn: document.getElementById("logout-btn"),
    viewRoot: document.getElementById("view-root"),
    toastRegion: document.getElementById("toast-region"),
    modalRoot: document.getElementById("modal-root"),
  };

  let fieldSeq = 0;
  let activeModal = null;

  /* ---------- DOM helpers ---------- */

  function appendChildren(node, children) {
    for (const child of children) {
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) {
        appendChildren(node, child);
      } else if (child instanceof Node) {
        node.appendChild(child);
      } else {
        node.appendChild(document.createTextNode(t(String(child))));
      }
    }
  }

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [key, value] of Object.entries(attrs)) {
        if (value === null || value === undefined || value === false) continue;
        if (key === "class") {
          node.className = value;
        } else if (key === "text") {
          node.textContent = t(value);
        } else if (key === "dataset") {
          Object.assign(node.dataset, value);
        } else if (key.startsWith("on") && typeof value === "function") {
          node.addEventListener(key.slice(2).toLowerCase(), value);
        } else if (DOM_PROPS.has(key)) {
          continue;
        } else if (key === "placeholder" || key === "title" || key === "aria-label") {
          node.setAttribute(key, t(String(value)));
        } else {
          node.setAttribute(key, value === true ? "" : String(value));
        }
      }
      for (const [key, value] of Object.entries(attrs)) {
        if (DOM_PROPS.has(key) && value !== null && value !== undefined) {
          node[key] = value;
        }
      }
    }
    appendChildren(node, children);
    return node;
  }

  function clear(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function field(labelText, control, hint) {
    let id = control.id;
    if (!id) {
      id = `field-${++fieldSeq}`;
      control.id = id;
    }
    const wrapper = el("div", { class: "field" }, el("label", { for: id, text: t(labelText) }), control);
    if (hint) wrapper.appendChild(el("p", { class: "hint", text: t(hint) }));
    return wrapper;
  }

  function checkboxField(labelText, control, hint) {
    if (!control.id) control.id = `field-${++fieldSeq}`;
    const wrapper = el(
      "div",
      { class: "field field-check" },
      el("label", { for: control.id, class: "check-label" }, control, el("span", { text: t(labelText) }))
    );
    if (hint) wrapper.appendChild(el("p", { class: "hint", text: t(hint) }));
    return wrapper;
  }

  function setFieldError(node, message) {
    if (!message) {
      node.hidden = true;
      node.textContent = "";
      return;
    }
    node.textContent = t(message);
    node.hidden = false;
  }

  function setAlert(node, message, tone) {
    if (!message) {
      node.hidden = true;
      node.textContent = "";
      node.className = "view-alert";
      return;
    }
    node.className = `view-alert alert alert-${tone || "error"}`;
    node.textContent = t(message);
    node.hidden = false;
  }

  function setPending(button, pending, pendingText, idleText) {
    button.disabled = pending;
    button.textContent = pending ? t(pendingText) : t(idleText);
    button.setAttribute("aria-busy", pending ? "true" : "false");
  }

  function parseList(value) {
    return String(value || "")
      .split(/[\n,]+/)
      .map((item) => item.trim())
      .filter(Boolean);
  }

  function badge(text, tone) {
    return el("span", { class: `badge badge-${tone || "neutral"}`, text: text });
  }

  function formatExpiry(unixSeconds) {
    if (typeof unixSeconds !== "number" || !Number.isFinite(unixSeconds)) return "—";
    const date = new Date(unixSeconds * 1000);
    if (Number.isNaN(date.getTime())) return "—";
    const iso = date.toISOString();
    return `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC`;
  }

  function expiryTone(status) {
    if (status === "active") return "ok";
    if (status === "pending") return "warn";
    if (status === "error") return "danger";
    return "neutral";
  }

  /* ---------- Toasts ---------- */

  function toast(message, kind) {
    const tone = kind || "info";
    const mark = tone === "error" ? "!" : tone === "ok" ? "OK" : "i";
    const node = el(
      "div",
      { class: `toast toast-${tone}`, role: tone === "error" ? "alert" : "status" },
      el("span", { class: "toast-mark", "aria-hidden": "true", text: mark }),
      el("span", { text: message })
    );
    dom.toastRegion.appendChild(node);
    window.setTimeout(() => {
      node.classList.add("toast-out");
      window.setTimeout(() => node.remove(), 240);
    }, 4200);
  }

  /* ---------- API ---------- */

  class ApiError extends Error {
    constructor(status, message) {
      super(message);
      this.name = "ApiError";
      this.status = status;
    }
  }

  async function api(path, options) {
    const opts = options || {};
    const method = opts.method || "GET";
    const request = {
      method: method,
      credentials: "same-origin",
      headers: {},
    };
    if (opts.body !== undefined) {
      request.headers["Content-Type"] = "application/json";
      request.body = JSON.stringify(opts.body);
    }
    if (method !== "GET" && method !== "HEAD" && state.csrfToken) {
      request.headers["X-CSRF-Token"] = state.csrfToken;
    }

    let response;
    try {
      response = await fetch(path, request);
    } catch (err) {
      throw new ApiError(0, "Network error — the admin server could not be reached.");
    }

    let data = null;
    let raw = "";
    try {
      raw = await response.text();
      if (raw) {
        data = JSON.parse(raw);
      }
    } catch (err) {
      data = null;
    }

    if (!response.ok) {
      if (response.status === 401 && !opts.skipAuthRedirect) {
        handleUnauthenticated();
      }
      const message =
        data && typeof data.error === "string"
          ? data.error
          : tf("Request failed with status {status}.", { status: response.status });
      throw new ApiError(response.status, message);
    }
    return data;
  }

  function handleUnauthenticated() {
    state.csrfToken = "";
    state.username = "";
    setVersion("");
    state.renderSeq += 1;
    closeActiveModal();
    clear(dom.viewRoot);
    showAuth("login");
    setAuthError("Session expired or unauthorized. Sign in again.");
  }

  function adoptSession(data) {
    state.csrfToken = data && typeof data.csrf_token === "string" ? data.csrf_token : "";
    state.username = data && typeof data.username === "string" ? data.username : "";
  }

  function setVersion(version) {
    const text = typeof version === "string" ? version.trim() : "";
    state.version = text;
    if (dom.versionLabel) {
      dom.versionLabel.textContent = text ? `rwaf v${text}` : "rwaf";
    }
  }

  /* ---------- Modals ---------- */

  function closeActiveModal() {
    if (activeModal) activeModal.close();
  }

  function openModal(options) {
    closeActiveModal();
    const titleId = "modal-title";
    const previousFocus = document.activeElement;
    const overlay = el("div", { class: "modal-overlay" });
    const dialog = el("div", {
      class: "modal",
      role: "dialog",
      "aria-modal": "true",
      "aria-labelledby": titleId,
      tabindex: "-1",
    });
    const head = el("div", { class: "modal-head" }, el("h2", { id: titleId, class: "modal-title", text: t(options.title) }));
    const bodyEl = el("div", { class: "modal-body" }, options.bodyNode);
    const footEl = el("div", { class: "modal-foot" });
    dialog.append(head, bodyEl, footEl);
    overlay.appendChild(dialog);
    dom.modalRoot.appendChild(overlay);
    document.body.classList.add("modal-open");

    let closed = false;
    function close() {
      if (closed) return;
      closed = true;
      document.removeEventListener("keydown", onKey, true);
      overlay.remove();
      document.body.classList.remove("modal-open");
      if (activeModal && activeModal.dialog === dialog) activeModal = null;
      if (options.onClose) {
        try {
          options.onClose();
        } catch (err) {
          /* closing must never throw */
        }
      }
      if (previousFocus && typeof previousFocus.focus === "function") {
        previousFocus.focus();
      }
    }

    function focusables() {
      return Array.from(
        dialog.querySelectorAll(
          'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
        )
      ).filter((node) => node.getClientRects().length > 0);
    }

    function onKey(event) {
      if (event.key === "Escape") {
        event.preventDefault();
        close();
        return;
      }
      if (event.key !== "Tab") return;
      const items = focusables();
      if (!items.length) {
        event.preventDefault();
        dialog.focus();
        return;
      }
      const first = items[0];
      const last = items[items.length - 1];
      if (event.shiftKey && (document.activeElement === first || document.activeElement === dialog)) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }

    document.addEventListener("keydown", onKey, true);
    overlay.addEventListener("mousedown", (event) => {
      if (event.target === overlay) close();
    });

    const footerNodes = typeof options.footer === "function" ? options.footer(close) : options.footer || [];
    appendChildren(footEl, footerNodes);

    activeModal = { dialog: dialog, close: close };
    const autofocus = dialog.querySelector("[data-autofocus]");
    if (autofocus) autofocus.focus();
    else dialog.focus();
    return { dialog: dialog, body: bodyEl, close: close };
  }

  function confirmDialog(options) {
    return new Promise((resolve) => {
      let settled = false;
      function finish(value) {
        if (settled) return;
        settled = true;
        resolve(value);
      }
      openModal({
        title: options.title,
        bodyNode: el("p", { class: "confirm-text", text: t(options.message) }),
        onClose: () => finish(false),
        footer: (close) => [
          el("button", { type: "button", class: "btn", text: "Cancel", onclick: () => { finish(false); close(); } }),
          el("button", {
            type: "button",
            class: options.danger === false ? "btn btn-primary" : "btn btn-danger",
            text: t(options.confirmLabel || "Confirm"),
            "data-autofocus": true,
            onclick: () => { finish(true); close(); },
          }),
        ],
      });
    });
  }

  /* ---------- Auth screen ---------- */

  function showBoot() {
    dom.boot.hidden = false;
    dom.auth.hidden = true;
    dom.shell.hidden = true;
    dom.bootText.textContent = t("Initializing console…");
    dom.bootError.hidden = true;
    dom.bootError.textContent = "";
    dom.bootActions.hidden = true;
  }

  function showBootError(message) {
    dom.bootText.textContent = t("Console could not start.");
    dom.bootError.textContent = message;
    dom.bootError.hidden = false;
    dom.bootActions.hidden = false;
  }

  function showAuth(mode) {
    const setup = mode === "setup";
    dom.boot.hidden = true;
    dom.shell.hidden = true;
    dom.auth.hidden = false;
    dom.setupForm.hidden = !setup;
    dom.loginForm.hidden = setup;
    state.authMode = setup ? "setup" : "login";
    dom.authHeading.textContent = setup ? t("Set up admin account") : t("Sign in");
    dom.authSub.textContent = setup
      ? t("No admin account exists yet. Create the single administrator for this console.")
      : t("Enter admin credentials to manage proxy hosts, certificates and WAF policy.");
    setAuthError("");
    setFieldError(dom.setupValidation, "");
    const target = document.getElementById(setup ? "setup-username" : "login-username");
    if (target) target.focus();
  }

  function setAuthError(message) {
    if (!message) {
      dom.authError.hidden = true;
      dom.authError.textContent = "";
      return;
    }
    dom.authError.textContent = t(message);
    dom.authError.hidden = false;
  }

  function showShell() {
    dom.boot.hidden = true;
    dom.auth.hidden = true;
    dom.shell.hidden = false;
    dom.userLabel.textContent = state.username || "admin";
  }

  function bindAuthForms() {
    dom.setupForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      setFieldError(dom.setupValidation, "");
      setAuthError("");
      const usernameInput = document.getElementById("setup-username");
      const passwordInput = document.getElementById("setup-password");
      const confirmInput = document.getElementById("setup-confirm");
      const username = usernameInput.value.trim();
      const password = passwordInput.value;
      const confirm = confirmInput.value;
      if (!username) {
        setFieldError(dom.setupValidation, "Username is required.");
        usernameInput.focus();
        return;
      }
      if (password.length < 8) {
        setFieldError(dom.setupValidation, "Password must be at least 8 characters.");
        passwordInput.focus();
        return;
      }
      if (password !== confirm) {
        setFieldError(dom.setupValidation, "Passwords do not match.");
        confirmInput.focus();
        return;
      }
      const submit = document.getElementById("setup-submit");
      setPending(submit, true, "Creating account…", "Create admin account");
      try {
        const data = await api("/api/setup", {
          method: "POST",
          body: { username: username, password: password },
          skipAuthRedirect: true,
        });
        adoptSession(data);
        dom.setupForm.reset();
        showShell();
        navigate("dashboard");
        toast("Admin account created.", "ok");
      } catch (err) {
        setAuthError(err && err.message ? err.message : "Setup failed.");
      } finally {
        setPending(submit, false, "Creating account…", "Create admin account");
      }
    });

    dom.loginForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      setAuthError("");
      const usernameInput = document.getElementById("login-username");
      const passwordInput = document.getElementById("login-password");
      const username = usernameInput.value.trim();
      const password = passwordInput.value;
      if (!username || !password) {
        setAuthError("Enter both username and password.");
        (username ? passwordInput : usernameInput).focus();
        return;
      }
      const submit = document.getElementById("login-submit");
      setPending(submit, true, "Signing in…", "Sign in");
      try {
        const data = await api("/api/login", {
          method: "POST",
          body: { username: username, password: password },
          skipAuthRedirect: true,
        });
        adoptSession(data);
        dom.loginForm.reset();
        showShell();
        navigate("dashboard");
      } catch (err) {
        setAuthError(err && err.message ? err.message : "Sign in failed.");
      } finally {
        setPending(submit, false, "Signing in…", "Sign in");
      }
    });
  }

  function bindLogout() {
    dom.logoutBtn.addEventListener("click", async () => {
      dom.logoutBtn.disabled = true;
      try {
        await api("/api/logout", { method: "POST", skipAuthRedirect: true });
      } catch (err) {
        if (err.status !== 401) toast(err.message || "Logout failed.", "error");
      } finally {
        dom.logoutBtn.disabled = false;
        state.csrfToken = "";
        state.username = "";
        state.hosts = [];
        state.certs = [];
        state.settings = null;
        setVersion("");
        state.renderSeq += 1;
        closeActiveModal();
        clear(dom.viewRoot);
        showAuth("login");
      }
    });
  }

  /* ---------- Navigation ---------- */

  function updateNav(view) {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      if (btn.dataset.view === view) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    });
  }

  function navigate(view, opts) {
    const allowed = [
      "dashboard",
      "hosts",
      "load-balancing",
      "health-checks",
      "pooling",
      "rate-limit",
      "honeypot",
      "certificates",
      "logs",
      "settings",
    ];
    const target = allowed.includes(view) ? view : "dashboard";
    state.view = target;
    if (!(opts && opts.fromHash) && window.location.hash !== `#${target}`) {
      window.location.hash = `#${target}`;
    }
    updateNav(target);
    closeActiveModal();
    const seq = ++state.renderSeq;
    clear(dom.viewRoot);
    const mount = el("div", { class: "view" });
    dom.viewRoot.appendChild(mount);
    const main = document.getElementById("main");
    if (target === "dashboard") renderDashboard(mount, seq);
    else if (target === "hosts") renderHosts(mount, seq);
    else if (target === "load-balancing") renderLoadBalancing(mount, seq);
    else if (target === "health-checks") renderHealthChecks(mount, seq);
    else if (target === "pooling") renderConnectionPooling(mount, seq);
    else if (target === "rate-limit") renderRateLimiting(mount, seq);
    else if (target === "honeypot") renderHoneypot(mount, seq);
    else if (target === "certificates") renderCertificates(mount, seq);
    else if (target === "logs") renderLogs(mount, seq);
    else renderSettings(mount, seq);
    if (main) main.focus({ preventScroll: true });
  }

  function bindNav() {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (btn.dataset.view) navigate(btn.dataset.view);
      });
    });
    window.addEventListener("hashchange", () => {
      if (!state.authenticated) return;
      const hashView = window.location.hash.replace(/^#/, "");
      if (hashView && hashView !== state.view) {
        navigate(hashView, { fromHash: true });
      }
    });
  }

  /* ---------- Shared render parts ---------- */

  function pageHeader(eyebrow, title, subtitle, actions) {
    return el(
      "header",
      { class: "page-head" },
      el(
        "div",
        { class: "page-head-text" },
        el("p", { class: "eyebrow", text: eyebrow }),
        el("h1", { text: title }),
        subtitle ? el("p", { class: "page-sub", text: subtitle }) : null
      ),
      actions ? el("div", { class: "page-actions" }, actions) : null
    );
  }

  function loadingBlock(label) {
    return el(
      "div",
      { class: "loading", role: "status", "aria-live": "polite" },
      el("span", { class: "spinner", "aria-hidden": "true" }),
      el("span", { text: label || "Loading…" })
    );
  }

  function errorBlock(message, onRetry) {
    return el(
      "div",
      { class: "alert alert-error alert-block", role: "alert" },
      el(
        "div",
        { class: "alert-body" },
        el("strong", { text: "Request failed." }),
        el("span", { text: message })
      ),
      onRetry ? el("button", { type: "button", class: "btn btn-small", text: "Retry", onclick: onRetry }) : null
    );
  }

  function statCard(label, value, note, tone) {
    return el(
      "div",
      { class: `stat-card${tone ? ` stat-${tone}` : ""}` },
      el("span", { class: "stat-label", text: label }),
      el("span", { class: "stat-value", text: value }),
      el("span", { class: "stat-note", text: note })
    );
  }

  function domainsCell(domains) {
    const list = Array.isArray(domains) ? domains : [];
    if (!list.length) return el("span", { class: "dash", text: "—" });
    return el(
      "div",
      { class: "domain-list" },
      list.map((domain) => el("span", { class: "domain-chip", text: String(domain) }))
    );
  }

  function certTable(certs, onDelete) {
    const table = el("table", { class: "data-table" });
    table.appendChild(
      el(
        "thead",
        null,
        el(
          "tr",
          null,
          el("th", { scope: "col", text: "Domains" }),
          el("th", { scope: "col", text: "Source" }),
          el("th", { scope: "col", text: "Expires" }),
          el("th", { scope: "col", text: "Status" }),
          el("th", { scope: "col", text: "Last error" }),
          onDelete ? el("th", { scope: "col", class: "col-actions", text: "Actions" }) : null
        )
      )
    );
    const tbody = el("tbody");
    for (const cert of certs) {
      const domains = Array.isArray(cert.domains) ? cert.domains : [];
      const label = domains.join(", ") || cert.id;
      const nowMs = Date.now();
      const expiryMs =
        typeof cert.not_after_unix === "number" ? cert.not_after_unix * 1000 : null;
      const isExpired = expiryMs !== null && expiryMs <= nowMs;
      const isExpiringSoon =
        cert.status === "active" &&
        expiryMs !== null &&
        !isExpired &&
        expiryMs - nowMs <= EXPIRY_SOON_MS;
      tbody.appendChild(
        el(
          "tr",
          null,
          el("td", { class: "cell-domains" }, domainsCell(domains)),
          el(
            "td",
            null,
            badge(
              cert.source === "acme" ? "acme" : String(cert.source || "custom"),
              cert.source === "acme" ? "info" : "neutral"
            )
          ),
          el("td", { class: "mono", text: formatExpiry(cert.not_after_unix) }),
          el(
            "td",
            null,
            el(
              "span",
              { class: "waf-cell" },
              badge(String(cert.status || "unknown"), expiryTone(cert.status)),
              isExpired
                ? badge("Expired", "danger")
                : isExpiringSoon
                  ? badge("Expiring soon", "warn")
                  : null
            )
          ),
          el(
            "td",
            { class: "cell-error" },
            cert.last_error
              ? el("span", { class: "error-text", text: String(cert.last_error) })
              : el("span", { class: "dash", text: "—" })
          ),
          onDelete
            ? el(
                "td",
                { class: "col-actions" },
                el("button", {
                  type: "button",
                  class: "btn btn-small btn-danger-ghost",
                  text: "Delete",
                  "aria-label": tf("Delete certificate for {label}", { label: label }),
                  onclick: () => onDelete(cert),
                })
              )
            : null
        )
      );
    }
    table.appendChild(tbody);
    return el("div", { class: "table-wrap" }, table);
  }

  /* ---------- Dashboard ---------- */

  function updatePanel(currentVersion) {
    const panel = el("section", { class: "panel", "aria-labelledby": "update-title" });
    const statusBadge = badge("Checking…", "neutral");
    panel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Maintenance" }),
          el("h2", { id: "update-title", text: "Software update" })
        ),
        statusBadge
      )
    );

    const currentValue = el("span", {
      class: "mono",
      text: currentVersion ? `v${currentVersion}` : "—",
    });
    const currentLine = el(
      "p",
      { class: "update-current" },
      el("span", { class: "muted", text: "Current version: " }),
      currentValue
    );
    const resultText = el("p", { class: "update-text", text: "Checking for updates…" });
    const summaryRow = el("div", { class: "update-summary" }, currentLine, resultText);
    const feedback = el("div", {
      class: "alert",
      role: "status",
      "aria-live": "polite",
      hidden: true,
    });
    const updateBtn = el("button", {
      type: "button",
      class: "btn btn-primary",
      text: "Update",
      disabled: true,
      title: "Checking for updates…",
    });
    const checkBtn = el("button", { type: "button", class: "btn", text: "Check for updates" });
    const actions = el("div", { class: "form-actions update-actions" }, updateBtn, checkBtn);
    panel.appendChild(
      el("div", { class: "form-body update-body" }, summaryRow, actions, feedback)
    );

    let updateAvailable = false;
    let updateIdleLabel = "Update";
    let updateTargetLabel = "latest";

    function setStatusBadge(label, tone) {
      statusBadge.className = `badge badge-${tone || "neutral"}`;
      statusBadge.textContent = t(label);
    }

    function showFeedback(message, tone) {
      if (!message) {
        feedback.hidden = true;
        feedback.textContent = "";
        feedback.className = "alert";
        return;
      }
      feedback.className = `alert alert-${tone || "info"}`;
      feedback.textContent = t(message);
      feedback.hidden = false;
    }

    let checkingUpdates = false;
    async function checkForUpdates() {
      if (checkingUpdates) return;
      checkingUpdates = true;
      updateAvailable = false;
      showFeedback("", "info");
      setStatusBadge("Checking…", "neutral");
      resultText.textContent = t("Checking for updates…");
      updateBtn.textContent = t("Update");
      updateBtn.disabled = true;
      updateBtn.setAttribute("title", t("Checking for updates…"));
      setPending(checkBtn, true, "Checking…", "Check for updates");
      try {
        const info = await api("/api/update/status");
        if (!panel.isConnected) return;
        if (info && typeof info.current_version === "string" && info.current_version) {
          setVersion(info.current_version);
          currentValue.textContent = `v${info.current_version}`;
        }
        if (info && info.error) {
          setStatusBadge("Check failed", "danger");
          resultText.textContent = "";
          updateBtn.textContent = t("Update");
          updateBtn.disabled = true;
          updateBtn.setAttribute("title", t("No newer release available."));
          showFeedback(tf("Could not check for updates: {error}", { error: info.error }), "warn");
          return;
        }
        if (info && info.update_available) {
          const latest = info.latest_version ? `v${info.latest_version}` : t("a newer release");
          updateAvailable = true;
          updateTargetLabel = latest;
          updateIdleLabel = tf("Update to {version}", { version: info.latest_version || "latest" });
          setStatusBadge("Update available", "warn");
          resultText.textContent = tf("Latest version: {latest}", { latest: latest });
          updateBtn.textContent = updateIdleLabel;
          updateBtn.disabled = false;
          updateBtn.removeAttribute("title");
        } else {
          setStatusBadge("Up to date", "ok");
          resultText.textContent = t("You are on the latest version.");
          updateBtn.textContent = t("Update");
          updateBtn.disabled = true;
          updateBtn.setAttribute("title", t("No newer release available."));
        }
      } catch (err) {
        if (err.status === 401 || !panel.isConnected) return;
        setStatusBadge("Check failed", "danger");
        resultText.textContent = "";
        updateBtn.textContent = t("Update");
        updateBtn.disabled = true;
        updateBtn.setAttribute("title", t("No newer release available."));
        showFeedback(
          tf("Could not check for updates: {error}", { error: err.message || t("request failed") }),
          "warn"
        );
      } finally {
        checkingUpdates = false;
        setPending(checkBtn, false, "Checking…", "Check for updates");
      }
    }

    checkBtn.addEventListener("click", () => {
      void checkForUpdates();
    });

    updateBtn.addEventListener("click", async () => {
      if (!updateAvailable) return;
      const targetLabel = updateTargetLabel;
      const confirmed = await confirmDialog({
        title: "Install update",
        message: tf(
          "Download and replace the running rwaf binary with {target}? Managed Linux services restart automatically; other setups need a manual restart.",
          { target: targetLabel }
        ),
        confirmLabel: "Update now",
        danger: false,
      });
      if (!confirmed) return;
      showFeedback("Downloading and applying update…", "info");
      setPending(updateBtn, true, "Updating…", updateIdleLabel);
      checkBtn.disabled = true;
      try {
        const result = await api("/api/update", { method: "POST" });
        if (!result) throw new Error("Empty update response.");
        if (result.updated) {
          const versionLabel = result.version ? `v${result.version}` : t("the new version");
          let message = tf("Updated to {version}.", { version: versionLabel });
          if (result.message && !result.restarting) {
            const detail = String(result.message).trim();
            message += detail.endsWith(".") ? ` ${detail}` : ` ${detail}.`;
          }
          updateAvailable = false;
          setStatusBadge("Up to date", "ok");
          updateBtn.setAttribute("title", t("No newer release available."));
          if (result.restarting) {
            message += " " + t("Restarting rwaf service automatically…");
            showFeedback(message, "ok");
            toast("Update installed — rwaf is restarting.", "ok");
            const waitForRestart = async () => {
              try {
                const session = await api("/api/session", { skipAuthRedirect: true });
                if (session && session.authenticated === false) {
                  window.location.reload();
                  return;
                }
              } catch (err) {
                /* service is restarting */
              }
              window.setTimeout(waitForRestart, 1500);
            };
            window.setTimeout(waitForRestart, 1500);
          } else {
            if (result.restart_required) {
              message += " " + t("Restart rwaf (systemctl restart rwaf, rc-service rwaf restart, or Restart-ScheduledTask rwaf) to apply.");
            }
            showFeedback(message, "ok");
            toast("Update installed — restart rwaf to apply.", "ok");
          }
        } else {
          updateAvailable = false;
          setStatusBadge("Up to date", "ok");
          updateBtn.setAttribute("title", t("No newer release available."));
          showFeedback(result.message || "Already up to date.", "info");
          toast("Already up to date.", "ok");
        }
      } catch (err) {
        if (err.status === 401) return;
        showFeedback(tf("Update failed: {error}", { error: err.message || t("request failed") }), "error");
      } finally {
        checkBtn.disabled = false;
        setPending(updateBtn, false, "Updating…", updateAvailable ? updateIdleLabel : "Update");
        updateBtn.disabled = !updateAvailable;
      }
    });

    window.setTimeout(() => {
      void checkForUpdates();
    }, 0);

    return panel;
  }

  async function renderDashboard(mount, seq) {
    mount.appendChild(pageHeader("Overview", "Dashboard", "Live edge proxy and certificate status."));
    const body = el("div", { class: "view-body" });
    mount.appendChild(body);
    body.appendChild(loadingBlock("Loading overview…"));

    let status;
    let certs;
    let recentBlocks;
    try {
      const results = await Promise.all([
        api("/api/status"),
        api("/api/certificates"),
        api("/api/logs?action=block&limit=5"),
      ]);
      status = results[0];
      certs = results[1];
      recentBlocks = results[2];
    } catch (err) {
      if (seq !== state.renderSeq || err.status === 401) return;
      clear(body);
      body.appendChild(errorBlock(err.message || "Failed to load dashboard.", () => navigate("dashboard")));
      return;
    }
    if (seq !== state.renderSeq) return;

    const currentVersion =
      status && typeof status.version === "string" ? status.version.trim() : "";
    setVersion(currentVersion);

    const certList = Array.isArray(certs) ? certs : [];
    const recentAttackEntries =
      recentBlocks && Array.isArray(recentBlocks.entries) ? recentBlocks.entries : [];
    state.certs = certList;
    const nowMs = Date.now();
    const expiring = certList
      .filter(
        (cert) =>
          typeof cert.not_after_unix === "number" &&
          cert.not_after_unix * 1000 - nowMs <= EXPIRY_SOON_MS
      )
      .sort((a, b) => a.not_after_unix - b.not_after_unix);

    clear(body);
    body.appendChild(
      el(
        "div",
        { class: "stat-grid" },
        statCard("Proxy hosts", String(status && status.hosts != null ? status.hosts : 0), "routes on the edge"),
        statCard(
          "Certificates",
          String(status && status.certificates != null ? status.certificates : 0),
          "stored TLS records"
        ),
        statCard(
          tf("Expiring ≤ {days} days", { days: EXPIRY_SOON_DAYS }),
          String(expiring.length),
          expiring.length ? "action recommended" : "all clear",
          expiring.length ? "warn" : "ok"
        ),
        statCard(
          "Total requests",
          String(status && status.total_requests != null ? status.total_requests : 0),
          "all traffic logged",
          "info"
        ),
        statCard(
          "Blocked requests",
          String(status && status.blocked_requests != null ? status.blocked_requests : 0),
          "403 / 429 / 413",
          status && status.blocked_requests > 0 ? "danger" : "ok"
        ),
        statCard(
          "Monitored requests",
          String(status && status.monitored_requests != null ? status.monitored_requests : 0),
          "log only",
          "info"
        ),
        statCard(
          "Dropped log / syslog",
          `${status && status.log_dropped_disk_writes ? status.log_dropped_disk_writes : 0} / ${status && status.syslog_dropped_messages ? status.syslog_dropped_messages : 0} / ${status && status.syslog_errors ? status.syslog_errors : 0}`,
          "disk / queue / errors",
          status &&
            ((status.log_dropped_disk_writes || 0) > 0 ||
              (status.syslog_dropped_messages || 0) > 0 ||
              (status.syslog_errors || 0) > 0)
            ? "warn"
            : "ok"
        )
      )
    );

    body.appendChild(updatePanel(currentVersion));

    const panel = el("section", { class: "panel", "aria-labelledby": "expiring-title" });
    panel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Certificate watch" }),
          el("h2", {
            id: "expiring-title",
            text: tf("Certificates expiring within {days} days", { days: EXPIRY_SOON_DAYS }),
          })
        ),
        el("button", { type: "button", class: "btn btn-small", text: "Refresh", onclick: () => navigate("dashboard") })
      )
    );

    if (!expiring.length) {
      panel.appendChild(
        el(
          "div",
          { class: "empty-state empty-ok" },
          el("span", { class: "empty-mark", "aria-hidden": "true", text: "OK" }),
          el("p", { text: "No certificates expiring soon." }),
          el("p", { class: "muted", text: "All stored certificates are valid for more than 30 days." })
        )
      );
    } else {
      const table = el("table", { class: "data-table" });
      table.appendChild(
        el(
          "thead",
          null,
          el(
            "tr",
            null,
            el("th", { scope: "col", text: "Domains" }),
            el("th", { scope: "col", text: "Expires" }),
            el("th", { scope: "col", text: "Remaining" }),
            el("th", { scope: "col", text: "Status" })
          )
        )
      );
      const tbody = el("tbody");
      for (const cert of expiring) {
        const days = Math.ceil((cert.not_after_unix * 1000 - nowMs) / 86400000);
        const remaining =
          days < 0
            ? tf("expired {days}d ago", { days: Math.abs(days) })
            : days === 0
              ? t("expires today")
              : tf("in {days} days", { days: days });
        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", { class: "cell-domains" }, domainsCell(cert.domains)),
            el("td", { class: "mono", text: formatExpiry(cert.not_after_unix) }),
            el("td", { class: "mono", text: remaining }),
            el("td", null, badge(String(cert.status || "unknown"), days <= 0 ? "danger" : "warn"))
          )
        );
      }
      table.appendChild(tbody);
      panel.appendChild(el("div", { class: "table-wrap" }, table));
    }
    body.appendChild(panel);

    const attacksPanel = el("section", { class: "panel", "aria-labelledby": "recent-attacks-title" });
    attacksPanel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Security watch" }),
          el("h2", { id: "recent-attacks-title", text: "Recent attacks" })
        ),
        el("button", {
          type: "button",
          class: "btn btn-small",
          text: "Open logs",
          onclick: () => navigate("logs"),
        })
      )
    );
    if (!recentAttackEntries.length) {
      attacksPanel.appendChild(
        el(
          "div",
          { class: "empty-state empty-ok" },
          el("span", { class: "empty-mark", "aria-hidden": "true", text: "OK" }),
          el("p", { text: "No blocked requests logged yet." }),
          el("p", { class: "muted", text: "Blocked attacks and WAF detections will appear here." })
        )
      );
    } else {
      const table = el("table", { class: "data-table" });
      table.appendChild(
        el(
          "thead",
          null,
          el(
            "tr",
            null,
            el("th", { scope: "col", text: "Time" }),
            el("th", { scope: "col", text: "Status" }),
            el("th", { scope: "col", text: "Client IP" }),
            el("th", { scope: "col", text: "Host" }),
            el("th", { scope: "col", text: "Request" }),
            el("th", { scope: "col", text: "Reason / Rules" })
          )
        )
      );
      const tbody = el("tbody");
      for (const entry of recentAttackEntries) {
        const rules = Array.isArray(entry.matched_rules) && entry.matched_rules.length
          ? `${entry.reason} · ${entry.matched_rules.join(", ")}`
          : String(entry.reason || "—");
        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", { class: "mono", text: formatLogTime(entry.timestamp_unix) }),
            el("td", { class: "mono", text: String(entry.status || 0) }),
            el("td", { class: "mono", text: String(entry.client_ip || "—") }),
            el("td", { class: "mono", text: String(entry.host || "—") }),
            el("td", { class: "mono cell-path", text: `${entry.method || "GET"} ${entry.path || "/"}` }),
            el("td", { class: "mono cell-rules", text: entry.risk_score ? `${rules} (${entry.risk_score})` : rules })
          )
        );
      }
      table.appendChild(tbody);
      attacksPanel.appendChild(el("div", { class: "table-wrap" }, table));
    }
    body.appendChild(attacksPanel);
  }

  /* ---------- Proxy Hosts ---------- */

  function hostTable(hosts, certs, handlers) {
    const table = el("table", { class: "data-table" });
    table.appendChild(
      el(
        "thead",
        null,
        el(
          "tr",
          null,
          el("th", { scope: "col", text: "Domains" }),
          el("th", { scope: "col", text: "Upstream" }),
          el("th", { scope: "col", text: "Certificate" }),
          el("th", { scope: "col", text: "WAF" }),
          el("th", { scope: "col", text: "Status" }),
          el("th", { scope: "col", class: "col-actions", text: "Actions" })
        )
      )
    );
    const tbody = el("tbody");
    for (const host of hosts) {
      const domains = Array.isArray(host.domains) ? host.domains : [];
      const domainLabel = domains.join(", ") || host.id;
      const hostType = host.host_type || "proxy";
      const extraCount = Array.isArray(host.extra_upstreams) ? host.extra_upstreams.length : 0;
      const pathCount = Array.isArray(host.path_routes) ? host.path_routes.length : 0;
      const hasMtls = Boolean(host.upstream_tls && host.upstream_tls.has_client_key);
      const hasCustomTls = Boolean(host.upstream_tls && !hasMtls);
      const lbBadge =
        hostType === "proxy" &&
        host.lb_algorithm &&
        host.lb_algorithm !== "weighted_round_robin"
          ? badge(host.lb_algorithm === "least_connections" ? "least-conn" : "ip-hash", "info")
          : null;
      let upstreamCell;
      if (hostType === "redirect") {
        upstreamCell = el(
          "span",
          { class: "upstream-cell" },
          badge(`${host.redirect_status || 301}`, "info"),
          el("span", { text: `→ ${host.redirect_to || ""}` }),
          host.force_https ? badge("HTTPS→", "info") : null,
          host.cors && host.cors.enabled ? badge("CORS", "info") : null
        );
      } else if (hostType === "block404") {
        upstreamCell = el(
          "span",
          { class: "upstream-cell" },
          badge("404", "warn"),
          el("span", { text: "404 Not Found" }),
          host.force_https ? badge("HTTPS→", "info") : null,
          host.cors && host.cors.enabled ? badge("CORS", "info") : null
        );
      } else {
        const upstream = `${host.scheme || "http"}://${host.upstream_host}:${host.upstream_port}${extraCount ? ` (+${extraCount})` : ""}`;
        upstreamCell = el(
          "span",
          { class: "upstream-cell" },
          el("span", { text: upstream }),
          host.force_https ? badge("HTTPS→", "info") : null,
          pathCount ? badge(`+${pathCount} path`, "info") : null,
          lbBadge,
          host.cors && host.cors.enabled ? badge("CORS", "info") : null,
          hasMtls ? badge("mTLS", "ok") : hasCustomTls ? badge("custom TLS", "info") : null
        );
      }
      const cert = host.certificate_id
        ? certs.find((item) => item.id === host.certificate_id)
        : null;
      let certNode;
      if (!host.certificate_id) {
        certNode = el("span", { class: "dash", text: "none" });
      } else if (cert) {
        const certDomains = Array.isArray(cert.domains) ? cert.domains.join(", ") : "";
        certNode = el(
          "span",
          { class: "mono cert-cell", title: tf("Certificate ID: {id}", { id: cert.id }) },
          el("span", { text: certDomains || cert.id }),
          badge(String(cert.status || "unknown"), expiryTone(cert.status))
        );
      } else {
        certNode = el("span", { class: "mono", text: host.certificate_id });
      }

      tbody.appendChild(
        el(
          "tr",
          null,
          el("td", { class: "cell-domains" }, domainsCell(domains)),
          el("td", { class: "cell-upstream" }, upstreamCell),
          el("td", null, certNode),
          el(
            "td",
            null,
            el(
              "span",
              { class: "waf-cell" },
              badge(host.waf_enabled ? "on" : "off", host.waf_enabled ? "ok" : "neutral"),
              host.waf_enabled && host.waf_policy ? badge("custom", "info") : null
            )
          ),
          el(
            "td",
            null,
            badge(host.enabled === false ? "disabled" : "enabled", host.enabled === false ? "warn" : "ok")
          ),
          el(
            "td",
            { class: "col-actions" },
            el(
              "div",
              { class: "row-actions" },
              el("button", {
                type: "button",
                class: "btn btn-small",
                text: host.enabled === false ? "Enable" : "Disable",
                "aria-label":
                  host.enabled === false
                    ? tf("Enable proxy host {label}", { label: domainLabel })
                    : tf("Disable proxy host {label}", { label: domainLabel }),
                onclick: () => handlers.onToggle(host),
              }),
              el("button", {
                type: "button",
                class: "btn btn-small",
                text: "Edit",
                "aria-label": tf("Edit proxy host {label}", { label: domainLabel }),
                onclick: () => handlers.onEdit(host),
              }),
              el("button", {
                type: "button",
                class: "btn btn-small btn-danger-ghost",
                text: "Delete",
                "aria-label": tf("Delete proxy host {label}", { label: domainLabel }),
                onclick: () => handlers.onDelete(host),
              })
            )
          )
        )
      );
    }
    table.appendChild(tbody);
    return el("div", { class: "table-wrap" }, table);
  }

  function normalizeDomainValue(value) {
    return String(value || "").trim().toLowerCase().replace(/\.+$/, "");
  }

  function domainPatternMatches(pattern, domain) {
    const normalizedPattern = normalizeDomainValue(pattern);
    const normalizedDomain = normalizeDomainValue(domain);
    if (!normalizedPattern || !normalizedDomain) return false;
    if (normalizedPattern === normalizedDomain) return true;
    if (!normalizedPattern.startsWith("*.")) return false;
    const suffix = normalizedPattern.slice(2);
    if (!suffix) return false;
    const marker = `.${suffix}`;
    if (!normalizedDomain.endsWith(marker)) return false;
    const prefix = normalizedDomain.slice(0, -marker.length);
    return Boolean(prefix) && !prefix.startsWith(".") && !prefix.endsWith(".") && !prefix.includes("..");
  }

  function certCoversDomains(cert, domains) {
    const patterns = Array.isArray(cert && cert.domains) ? cert.domains : [];
    return domains.every((domain) =>
      patterns.some((pattern) => domainPatternMatches(pattern, domain))
    );
  }

  function certsOverlapDomains(cert, domains) {
    const patterns = Array.isArray(cert && cert.domains) ? cert.domains : [];
    return domains.some((domain) =>
      patterns.some(
        (pattern) =>
          domainPatternMatches(pattern, domain) || domainPatternMatches(domain, pattern)
      )
    );
  }

  function certOptionText(cert) {
    const domains = Array.isArray(cert.domains) ? cert.domains.join(", ") : "";
    const source = cert.source === "acme" ? t("acme") : t(String(cert.source || "custom"));
    const status = t(String(cert.status || "unknown"));
    return `${domains || cert.id} — ${source} · ${status}`;
  }

  const BUILTIN_CATEGORIES = [
    { key: "sqli", label: "SQL Injection (SQLi)" },
    { key: "xss", label: "Cross-Site Scripting (XSS)" },
    { key: "lfi", label: "Path Traversal / File Leak (LFI)" },
    { key: "rce", label: "Command Execution (RCE)" },
    { key: "scanner", label: "Scanner Bots" },
    { key: "ssrf", label: "SSRF Protection" },
    { key: "xxe", label: "XML External Entity (XXE)" },
    { key: "ssti", label: "Template Injection (SSTI)" },
    { key: "jndi", label: "JNDI / Log4Shell" },
    { key: "nosqli", label: "NoSQL Injection" },
    { key: "protocol", label: "Protocol Anomalies" },
  ];

  function createCategoryCheckboxes(disabledList, idPrefix) {
    const disabledSet = new Set(
      (Array.isArray(disabledList) ? disabledList : []).map((c) => String(c).toLowerCase())
    );
    const inputs = {};
    const container = el("div", { class: "cat-grid" });
    for (const cat of BUILTIN_CATEGORIES) {
      const box = el("input", { id: `${idPrefix}-${cat.key}`, type: "checkbox" });
      box.checked = !disabledSet.has(cat.key);
      inputs[cat.key] = box;
      container.appendChild(checkboxField(cat.label, box));
    }
    return {
      container,
      getDisabled() {
        return BUILTIN_CATEGORIES.filter((cat) => !inputs[cat.key].checked).map((cat) => cat.key);
      },
    };
  }

  function createRulesEditor(initialRules, emptyText) {
    const rulesTbody = el("tbody");
    const emptyRulesRow = el(
      "tr",
      { class: "empty-row" },
      el(
        "td",
        { colspan: "9" },
        el("span", {
          class: "muted",
          text: emptyText || "No custom rules yet. Built-in protections stay active in Auto mode.",
        })
      )
    );

    function refreshEmpty() {
      const hasRows = rulesTbody.querySelectorAll("tr.rule-row").length > 0;
      if (hasRows && emptyRulesRow.parentNode) emptyRulesRow.remove();
      if (!hasRows && !emptyRulesRow.parentNode) rulesTbody.appendChild(emptyRulesRow);
    }

    function addRuleRow(rule, focusId) {
      const idInput = el("input", {
        type: "text",
        "data-field": "id",
        "aria-label": "Rule ID",
        spellcheck: false,
        autocomplete: "off",
      });
      idInput.value = rule && rule.id ? rule.id : "";
      const categoryInput = el("input", {
        type: "text",
        "data-field": "category",
        "aria-label": "Rule category",
        spellcheck: false,
        autocomplete: "off",
      });
      categoryInput.value = rule && rule.category ? rule.category : "";
      const kindSelect = el(
        "select",
        { "data-field": "kind", "aria-label": "Rule kind" },
        el("option", { value: "literal", text: "literal" }),
        el("option", { value: "regex", text: "regex" })
      );
      kindSelect.value = rule && rule.kind === "regex" ? "regex" : "literal";
      const targetOptions = ["any", "path", "query", "headers", "user_agent", "referer", "cookie", "body"];
      const targetSelect = el(
        "select",
        { "data-field": "target", "aria-label": "Rule target" },
        targetOptions.map((opt) => el("option", { value: opt, text: opt }))
      );
      targetSelect.value =
        rule && targetOptions.includes(rule.target) ? rule.target : "any";
      const patternInput = el("input", {
        type: "text",
        "data-field": "pattern",
        "aria-label": "Rule pattern",
        spellcheck: false,
        autocomplete: "off",
      });
      patternInput.value = rule && rule.pattern ? rule.pattern : "";
      const scoreInput = el("input", {
        type: "number",
        min: "1",
        step: "1",
        "data-field": "score",
        "aria-label": "Rule score",
      });
      scoreInput.value = String(rule && rule.score != null ? rule.score : 5);
      const paranoiaSelect = el(
        "select",
        { "data-field": "paranoia_level", "aria-label": "Paranoia level" },
        el("option", { value: "1", text: "1" }),
        el("option", { value: "2", text: "2" }),
        el("option", { value: "3", text: "3" }),
        el("option", { value: "4", text: "4" })
      );
      paranoiaSelect.value = String(
        rule && rule.paranoia_level != null ? rule.paranoia_level : 1
      );
      const transformsInput = el("input", {
        type: "text",
        "data-field": "transforms",
        "aria-label": "Transforms",
        spellcheck: false,
        autocomplete: "off",
        placeholder: "lowercase, url_decode_uni",
      });
      transformsInput.value =
        rule && Array.isArray(rule.transforms) ? rule.transforms.join(", ") : "";
      const removeBtn = el("button", {
        type: "button",
        class: "btn btn-small btn-danger-ghost",
        text: "Remove",
        "aria-label": "Remove rule row",
        onclick: () => {
          row.remove();
          refreshEmpty();
        },
      });
      const row = el(
        "tr",
        { class: "rule-row" },
        el("td", null, idInput),
        el("td", null, categoryInput),
        el("td", null, kindSelect),
        el("td", null, targetSelect),
        el("td", { class: "cell-pattern" }, patternInput),
        el("td", null, scoreInput),
        el("td", null, paranoiaSelect),
        el("td", null, transformsInput),
        el("td", { class: "col-actions" }, removeBtn)
      );
      row.dataset.crsId = rule && rule.crs_id != null ? String(rule.crs_id) : "";
      rulesTbody.appendChild(row);
      refreshEmpty();
      if (focusId) idInput.focus();
    }

    const addButton = el("button", {
      type: "button",
      class: "btn btn-small",
      text: "Add rule",
      onclick: () =>
        addRuleRow({ id: "", category: "custom", kind: "literal", target: "any", pattern: "", score: 5 }, true),
    });

    const table = el(
      "table",
      { class: "data-table rules-table" },
      el(
        "thead",
        null,
        el(
          "tr",
          null,
          el("th", { scope: "col", text: "ID" }),
          el("th", { scope: "col", text: "Category" }),
          el("th", { scope: "col", text: "Kind" }),
          el("th", { scope: "col", text: "Target" }),
          el("th", { scope: "col", text: "Pattern" }),
          el("th", { scope: "col", text: "Score" }),
          el("th", { scope: "col", text: "PL" }),
          el("th", { scope: "col", text: "Transforms" }),
          el("th", { scope: "col", class: "col-actions", text: "" })
        )
      ),
      rulesTbody
    );

    for (const rule of Array.isArray(initialRules) ? initialRules : []) addRuleRow(rule, false);
    refreshEmpty();

    return {
      node: el("div", { class: "table-wrap" }, table),
      addButton,
      addRules(rules) {
        const existing = new Set();
        rulesTbody.querySelectorAll("tr.rule-row").forEach((row) => {
          existing.add((row.querySelector('[data-field="id"]').value || "").trim());
        });
        let added = 0;
        let duplicates = 0;
        for (const rule of Array.isArray(rules) ? rules : []) {
          const id = rule && rule.id != null ? String(rule.id).trim() : "";
          if (existing.has(id)) {
            duplicates += 1;
            continue;
          }
          existing.add(id);
          addRuleRow(rule, false);
          added += 1;
        }
        refreshEmpty();
        return { added, duplicates };
      },
      collect() {
        const rules = [];
        rulesTbody.querySelectorAll("tr.rule-row").forEach((row, index) => {
          const id = (row.querySelector('[data-field="id"]').value || "").trim();
          const category = (row.querySelector('[data-field="category"]').value || "").trim();
          const kind = row.querySelector('[data-field="kind"]').value === "regex" ? "regex" : "literal";
          const target = row.querySelector('[data-field="target"]').value || "any";
          const pattern = row.querySelector('[data-field="pattern"]').value || "";
          const scoreRaw = (row.querySelector('[data-field="score"]').value || "").trim();
          const score = Number(scoreRaw);
          if (!Number.isInteger(score) || score < 1) {
            throw new Error(tf("Rule row {row}: score must be a positive integer.", { row: index + 1 }));
          }
          if (pattern === "") {
            throw new Error(tf("Rule row {row}: pattern must not be empty.", { row: index + 1 }));
          }
          const plRaw = (row.querySelector('[data-field="paranoia_level"]').value || "1").trim();
          const paranoiaLevel = Number(plRaw);
          if (!Number.isInteger(paranoiaLevel) || paranoiaLevel < 1 || paranoiaLevel > 4) {
            throw new Error(tf("Rule row {row}: paranoia level must be between 1 and 4.", { row: index + 1 }));
          }
          const transforms = (row.querySelector('[data-field="transforms"]').value || "")
            .split(/[,\s]+/)
            .map((value) => value.trim())
            .filter(Boolean);
          const rule = { id, category, kind, target, pattern, score, paranoia_level: paranoiaLevel };
          if (transforms.length) rule.transforms = transforms;
          const crsId = row.dataset.crsId;
          if (crsId && /^\d+$/.test(crsId)) rule.crs_id = Number(crsId);
          rules.push(rule);
        });
        return rules;
      },
    };
  }

  function splitNonEmptyLines(value) {
    return String(value || "")
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
  }

  function validateBodyInspectionInputs(excludedInput, contentTypesInput, errorNode) {
    const excludedPaths = splitNonEmptyLines(excludedInput.value);
    for (const p of excludedPaths) {
      if (!p.startsWith("/")) {
        setFieldError(errorNode, tf("Excluded path '{path}' must start with '/'.", { path: p }));
        excludedInput.focus();
        return null;
      }
    }
    const contentTypes = splitNonEmptyLines(contentTypesInput.value);
    for (const ct of contentTypes) {
      if (/\s/.test(ct)) {
        setFieldError(errorNode, tf("Content type '{ct}' must not contain spaces.", { ct }));
        contentTypesInput.focus();
        return null;
      }
    }
    return { excludedPaths, contentTypes };
  }

  function openHostModal(host, onSaved) {
    const isEdit = Boolean(host);
    const certs = state.certs || [];
    const initialCert =
      isEdit && host.certificate_id
        ? certs.find((cert) => cert.id === host.certificate_id) || null
        : null;

    const domainsInput = el("textarea", {
      id: "host-domains",
      rows: "2",
      required: true,
      spellcheck: false,
      placeholder: "app.example.com, www.example.com",
      "data-autofocus": true,
    });
    if (isEdit) domainsInput.value = (host.domains || []).join(", ");

    const hostTypeSelect = el(
      "select",
      { id: "host-type" },
      el("option", { value: "proxy", text: "Reverse proxy" }),
      el("option", { value: "redirect", text: "HTTP redirect" }),
      el("option", { value: "block404", text: "404 Not Found" })
    );
    hostTypeSelect.value =
      isEdit && (host.host_type === "redirect" || host.host_type === "block404")
        ? host.host_type
        : "proxy";

    const forceHttpsCheckbox = el("input", { id: "host-force-https", type: "checkbox" });
    forceHttpsCheckbox.checked = Boolean(isEdit && host.force_https);

    const redirectToInput = el("input", {
      id: "host-redirect-to",
      type: "url",
      spellcheck: false,
      placeholder: "https://example.com",
    });
    if (isEdit && host.redirect_to) redirectToInput.value = host.redirect_to;

    const redirectStatusSelect = el(
      "select",
      { id: "host-redirect-status" },
      el("option", { value: "301", text: "301 Moved Permanently" }),
      el("option", { value: "302", text: "302 Found (temporary)" }),
      el("option", { value: "307", text: "307 Temporary Redirect" }),
      el("option", { value: "308", text: "308 Permanent Redirect" })
    );
    redirectStatusSelect.value = String(
      isEdit && [301, 302, 307, 308].includes(host.redirect_status)
        ? host.redirect_status
        : 301
    );

    const redirectPreservePathCheckbox = el("input", {
      id: "host-redirect-preserve-path",
      type: "checkbox",
    });
    redirectPreservePathCheckbox.checked = isEdit ? host.redirect_preserve_path !== false : true;

    const schemeSelect = el(
      "select",
      { id: "host-scheme" },
      el("option", { value: "http", text: "http" }),
      el("option", { value: "https", text: "https" })
    );
    if (isEdit && host.scheme === "https") schemeSelect.value = "https";
    const upstreamHttp2Checkbox = el("input", { id: "host-upstream-http2", type: "checkbox" });
    upstreamHttp2Checkbox.checked = Boolean(isEdit && host.upstream_http2);

    const hostInput = el("input", {
      id: "host-upstream-host",
      type: "text",
      placeholder: "127.0.0.1",
      spellcheck: false,
      autocomplete: "off",
    });
    if (isEdit) hostInput.value = host.upstream_host || "";

    const portInput = el("input", {
      id: "host-upstream-port",
      type: "number",
      min: "1",
      max: "65535",
      step: "1",
      placeholder: "8080",
    });
    if (isEdit && host.upstream_port) portInput.value = String(host.upstream_port);

    const upstreamHostHeaderInput = el("input", {
      id: "host-upstream-host-header",
      type: "text",
      spellcheck: false,
      placeholder: "$upstream or api.internal",
    });
    if (isEdit && host.upstream_host_header) {
      upstreamHostHeaderInput.value = host.upstream_host_header;
    }

    const lbAlgorithmSelect = el(
      "select",
      { id: "host-lb-algorithm" },
      el("option", { value: "weighted_round_robin", text: "Weighted round-robin" }),
      el("option", { value: "least_connections", text: "Least connections" }),
      el("option", { value: "ip_hash", text: "IP hash (sticky)" })
    );
    lbAlgorithmSelect.value =
      isEdit &&
      (host.lb_algorithm === "least_connections" || host.lb_algorithm === "ip_hash")
        ? host.lb_algorithm
        : "weighted_round_robin";

    const passiveMaxFailsInput = el("input", {
      id: "host-passive-max-fails",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "3",
    });
    if (isEdit && host.passive_max_fails != null) {
      passiveMaxFailsInput.value = String(host.passive_max_fails);
    }

    const passiveFailTimeoutInput = el("input", {
      id: "host-passive-fail-timeout",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "30",
    });
    if (isEdit && host.passive_fail_timeout_secs != null) {
      passiveFailTimeoutInput.value = String(host.passive_fail_timeout_secs);
    }

    const existingCustomHeaders = isEdit && host.custom_headers ? host.custom_headers : {};
    const formatHeaderRules = (rules) =>
      Array.isArray(rules) ? rules.map((r) => `${r.name}: ${r.value}`).join("\n") : "";
    const hasCustomHeaders =
      (Array.isArray(existingCustomHeaders.set_request_headers) &&
        existingCustomHeaders.set_request_headers.length > 0) ||
      (Array.isArray(existingCustomHeaders.remove_request_headers) &&
        existingCustomHeaders.remove_request_headers.length > 0) ||
      (Array.isArray(existingCustomHeaders.set_response_headers) &&
        existingCustomHeaders.set_response_headers.length > 0) ||
      (Array.isArray(existingCustomHeaders.remove_response_headers) &&
        existingCustomHeaders.remove_response_headers.length > 0);
    const customHeadersToggle = el("input", { id: "host-custom-headers-toggle", type: "checkbox" });
    customHeadersToggle.checked = hasCustomHeaders;
    const setReqHeadersInput = el("textarea", {
      id: "host-set-req-headers",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "X-Edge-Env: prod",
    });
    setReqHeadersInput.value = formatHeaderRules(existingCustomHeaders.set_request_headers);
    const removeReqHeadersInput = el("textarea", {
      id: "host-rm-req-headers",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "X-Internal-Token",
    });
    removeReqHeadersInput.value = Array.isArray(existingCustomHeaders.remove_request_headers)
      ? existingCustomHeaders.remove_request_headers.join("\n")
      : "";
    const setRespHeadersInput = el("textarea", {
      id: "host-set-resp-headers",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "X-Served-By: rwaf",
    });
    setRespHeadersInput.value = formatHeaderRules(existingCustomHeaders.set_response_headers);
    const removeRespHeadersInput = el("textarea", {
      id: "host-rm-resp-headers",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "X-Powered-By",
    });
    removeRespHeadersInput.value = Array.isArray(existingCustomHeaders.remove_response_headers)
      ? existingCustomHeaders.remove_response_headers.join("\n")
      : "";
    const customHeadersDetails = el(
      "div",
      { class: "host-tls-details", hidden: !hasCustomHeaders },
      field("Set request headers (Name: Value, one per line)", setReqHeadersInput),
      field("Remove request headers (one name per line)", removeReqHeadersInput),
      field("Set response headers (Name: Value, one per line)", setRespHeadersInput),
      field("Remove response headers (one name per line)", removeRespHeadersInput)
    );
    customHeadersToggle.addEventListener("change", () => {
      customHeadersDetails.hidden = !customHeadersToggle.checked;
    });

    const existingCors = isEdit && host.cors ? host.cors : {};
    const corsEnabledCheckbox = el("input", { id: "host-cors-enabled", type: "checkbox" });
    corsEnabledCheckbox.checked = Boolean(existingCors.enabled);
    const corsOriginsInput = el("textarea", {
      id: "host-cors-origins",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "https://app.example.com",
    });
    corsOriginsInput.value = Array.isArray(existingCors.allowed_origins)
      ? existingCors.allowed_origins.join("\n")
      : "";
    const corsMethodsInput = el("input", {
      id: "host-cors-methods",
      type: "text",
      spellcheck: false,
      class: "mono",
      placeholder: "GET, POST, PUT, PATCH, DELETE, OPTIONS",
    });
    corsMethodsInput.value =
      Array.isArray(existingCors.allowed_methods) && existingCors.allowed_methods.length
        ? existingCors.allowed_methods.join(", ")
        : "GET, POST, PUT, PATCH, DELETE, OPTIONS";
    const corsHeadersInput = el("input", {
      id: "host-cors-headers",
      type: "text",
      spellcheck: false,
      class: "mono",
      placeholder: "Authorization, Content-Type",
    });
    corsHeadersInput.value = Array.isArray(existingCors.allowed_headers)
      ? existingCors.allowed_headers.join(", ")
      : "";
    const corsExposeInput = el("input", {
      id: "host-cors-expose",
      type: "text",
      spellcheck: false,
      class: "mono",
      placeholder: "X-Request-Id",
    });
    corsExposeInput.value = Array.isArray(existingCors.expose_headers)
      ? existingCors.expose_headers.join(", ")
      : "";
    const corsCredentialsCheckbox = el("input", { id: "host-cors-credentials", type: "checkbox" });
    corsCredentialsCheckbox.checked = Boolean(existingCors.allow_credentials);
    const corsMaxAgeInput = el("input", {
      id: "host-cors-max-age",
      type: "number",
      min: "0",
      step: "1",
      placeholder: "600",
    });
    if (existingCors.max_age_secs != null) {
      corsMaxAgeInput.value = String(existingCors.max_age_secs);
    }
    const corsDetails = el(
      "div",
      { class: "host-tls-details", hidden: !corsEnabledCheckbox.checked },
      field(
        "Allowed origins (one per line)",
        corsOriginsInput,
        "Use exact origins like https://app.example.com or * (without credentials)."
      ),
      field("Allowed methods", corsMethodsInput),
      field("Allowed headers (comma or newline separated)", corsHeadersInput),
      field("Expose headers (comma or newline separated)", corsExposeInput),
      checkboxField(
        "Allow credentials",
        corsCredentialsCheckbox,
        "Cannot be combined with * in allowed origins."
      ),
      field("Preflight max age (s)", corsMaxAgeInput)
    );
    corsEnabledCheckbox.addEventListener("change", () => {
      corsDetails.hidden = !corsEnabledCheckbox.checked;
    });

    const sslCheckbox = el("input", { id: "host-ssl-enabled", type: "checkbox" });
    sslCheckbox.checked = Boolean(isEdit && host.certificate_id);

    const certSourceSelect = el(
      "select",
      { id: "host-cert-source" },
      el("option", { value: "letsencrypt", text: "Let's Encrypt (ACME)" }),
      el("option", { value: "manual", text: "Manual SSL certificate" })
    );
    certSourceSelect.value =
      isEdit && host.certificate_id && (!initialCert || initialCert.source !== "acme")
        ? "manual"
        : "letsencrypt";

    const manualCerts = certs.filter((cert) => cert.source !== "acme");
    const manualCertSelect = el("select", { id: "host-manual-cert" });
    for (const cert of manualCerts) {
      manualCertSelect.appendChild(
        el("option", { value: cert.id, text: certOptionText(cert) })
      );
    }
    if (isEdit && host.certificate_id && !initialCert) {
      manualCertSelect.appendChild(
        el("option", {
          value: host.certificate_id,
          text: `${host.certificate_id} ${t("(not found)")}`,
        })
      );
    }
    manualCertSelect.appendChild(
      el("option", { value: "__new__", text: "Upload new manual certificate…" })
    );
    if (isEdit && host.certificate_id && !initialCert) {
      manualCertSelect.value = host.certificate_id;
    } else if (isEdit && host.certificate_id && initialCert && initialCert.source !== "acme") {
      manualCertSelect.value = host.certificate_id;
    } else if (manualCerts.length) {
      manualCertSelect.value = manualCerts[0].id;
    } else {
      manualCertSelect.value = "__new__";
    }

    const manualCertInput = el("textarea", {
      id: "host-manual-cert-pem",
      rows: "4",
      spellcheck: false,
      autocomplete: "off",
      class: "mono",
      placeholder: "-----BEGIN CERTIFICATE-----",
    });
    const manualKeyInput = el("textarea", {
      id: "host-manual-key-pem",
      rows: "4",
      spellcheck: false,
      autocomplete: "off",
      class: "mono",
      placeholder: "-----BEGIN PRIVATE KEY-----",
    });

    const letsencryptNote = el(
      "div",
      { class: "alert alert-info", role: "note" },
      el("p", {
        text: "Saves the host and requests a Let's Encrypt (ACME HTTP-01) certificate for the domains above. Requires ACME email configured in Settings and port 80 reachable from the internet. An existing matching ACME certificate is reused.",
      })
    );

    const manualCertField = field(
      "Manual certificate",
      manualCertSelect,
      "Select an uploaded manual certificate or upload a new one."
    );
    const manualFields = el(
      "div",
      { class: "manual-cert-fields" },
      field(
        "Manual certificate PEM",
        manualCertInput,
        "PEM certificate chain covering the domains above."
      ),
      field(
        "Manual private key PEM",
        manualKeyInput,
        "Key material is stored in state and never returned by the API."
      )
    );

    const sslDetails = el(
      "div",
      { class: "ssl-details" },
      field(
        "Certificate source",
        certSourceSelect,
        "Choose automatic Let's Encrypt (ACME) issuance or a manual PEM certificate."
      ),
      letsencryptNote,
      manualCertField,
      manualFields
    );

    const enabledCheckbox = el("input", { id: "host-enabled", type: "checkbox" });
    enabledCheckbox.checked = isEdit ? host.enabled !== false : true;

    const wafCheckbox = el("input", { id: "host-waf", type: "checkbox" });
    wafCheckbox.checked = isEdit ? Boolean(host.waf_enabled) : true;

    const challengeCheckbox = el("input", { id: "host-challenge", type: "checkbox" });
    challengeCheckbox.checked = isEdit ? Boolean(host.challenge_enabled) : false;

    const maxBodyInput = el("input", {
      id: "host-max-body",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "Inherit global",
    });
    if (isEdit && host.max_request_body_bytes != null) {
      maxBodyInput.value = String(host.max_request_body_bytes);
    }

    const extraUpstreamsInput = el("textarea", {
      id: "host-extra-upstreams",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "127.0.0.1:8081@3\n127.0.0.1:8082@1",
    });
    if (isEdit && Array.isArray(host.extra_upstreams) && host.extra_upstreams.length) {
      extraUpstreamsInput.value = host.extra_upstreams
        .map(formatWeightedUpstream)
        .join("\n");
    }

    const connectTimeoutInput = el("input", {
      id: "host-connect-timeout",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "5000",
    });
    if (isEdit && host.connect_timeout_ms != null) {
      connectTimeoutInput.value = String(host.connect_timeout_ms);
    }

    const readTimeoutInput = el("input", {
      id: "host-read-timeout",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "30000",
    });
    if (isEdit && host.read_timeout_ms != null) {
      readTimeoutInput.value = String(host.read_timeout_ms);
    }

    const writeTimeoutInput = el("input", {
      id: "host-write-timeout",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "30000",
    });
    if (isEdit && host.write_timeout_ms != null) {
      writeTimeoutInput.value = String(host.write_timeout_ms);
    }

    const healthCheckInput = el("input", {
      id: "host-hc-interval",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "10",
    });
    if (isEdit && host.health_check_interval_secs != null) {
      healthCheckInput.value = String(host.health_check_interval_secs);
    }
    const existingHealthHttp = isEdit && host.health_check_http ? host.health_check_http : null;
    const healthCheckPathInput = el("input", {
      id: "host-hc-path",
      type: "text",
      placeholder: "/healthz",
      spellcheck: false,
    });
    if (existingHealthHttp && existingHealthHttp.path) {
      healthCheckPathInput.value = existingHealthHttp.path;
    }
    const healthCheckStatusInput = el("input", {
      id: "host-hc-status",
      type: "number",
      min: "100",
      max: "599",
      step: "1",
      placeholder: "200-399",
    });
    if (existingHealthHttp && existingHealthHttp.expected_status != null) {
      healthCheckStatusInput.value = String(existingHealthHttp.expected_status);
    }
    const healthCheckHostInput = el("input", {
      id: "host-hc-host",
      type: "text",
      placeholder: "Host header (optional)",
      spellcheck: false,
    });
    if (existingHealthHttp && existingHealthHttp.host) {
      healthCheckHostInput.value = existingHealthHttp.host;
    }

    const existingPolicy = isEdit && host.waf_policy ? host.waf_policy : null;
    const hostWafCustomCheckbox = el("input", { id: "host-waf-custom", type: "checkbox" });
    hostWafCustomCheckbox.checked = Boolean(existingPolicy);

    const hwModeSelect = el(
      "select",
      { id: "hw-mode" },
      el("option", { value: "", text: "Inherit global setting" }),
      el("option", { value: "block", text: "Block" }),
      el("option", { value: "monitor", text: "Monitor (log only)" })
    );
    hwModeSelect.value = existingPolicy && existingPolicy.mode ? existingPolicy.mode : "";

    const hwThresholdInput = el("input", {
      id: "hw-threshold",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "Inherit global",
    });
    if (existingPolicy && existingPolicy.threshold != null) {
      hwThresholdInput.value = String(existingPolicy.threshold);
    }
    const hwParanoiaInput = el("input", {
      id: "hw-paranoia",
      type: "number",
      min: "1",
      max: "4",
      step: "1",
      placeholder: "Inherit global",
    });
    if (existingPolicy && existingPolicy.paranoia_level != null) {
      hwParanoiaInput.value = String(existingPolicy.paranoia_level);
    }

    const hwRuleModeSelect = el(
      "select",
      { id: "hw-rule-mode" },
      el("option", { value: "", text: "Inherit global setting" }),
      el("option", { value: "auto", text: "Auto (built-in protections + custom rules)" }),
      el("option", { value: "custom_only", text: "Custom list only (ignore built-in rules)" })
    );
    hwRuleModeSelect.value =
      existingPolicy && existingPolicy.rule_mode ? existingPolicy.rule_mode : "";

    const hwOverrideCatsCheckbox = el("input", { id: "hw-override-cats", type: "checkbox" });
    hwOverrideCatsCheckbox.checked = Boolean(
      existingPolicy && Array.isArray(existingPolicy.disabled_builtin_categories)
    );
    const hwCats = createCategoryCheckboxes(
      existingPolicy ? existingPolicy.disabled_builtin_categories : [],
      "hw-cat"
    );

    const existingBi = existingPolicy && existingPolicy.body_inspection ? existingPolicy.body_inspection : null;
    const hwBiModeSelect = el(
      "select",
      { id: "hw-bi-mode" },
      el("option", { value: "", text: "Inherit global setting" }),
      el("option", { value: "auto", text: "Auto (form/JSON/text, skip uploads)" }),
      el("option", { value: "custom", text: "Custom list (selected content types only)" }),
      el("option", { value: "off", text: "Off (do not inspect request bodies)" })
    );
    hwBiModeSelect.value = existingBi && existingBi.mode ? existingBi.mode : "";

    const hwBiLimitInput = el("input", {
      id: "hw-bi-limit",
      type: "number",
      min: "1",
      max: "10485760",
      step: "1",
      placeholder: "Inherit global",
    });
    if (existingPolicy && existingPolicy.body_inspection_limit_bytes != null) {
      hwBiLimitInput.value = String(existingPolicy.body_inspection_limit_bytes);
    }

    const hwBiMultipartCheckbox = el("input", { id: "hw-bi-multipart", type: "checkbox" });
    hwBiMultipartCheckbox.checked = Boolean(existingBi && existingBi.inspect_multipart);
    const hwBiExcludedInput = el("textarea", {
      id: "hw-bi-excluded",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "/upload\n/media",
    });
    hwBiExcludedInput.value = existingBi && Array.isArray(existingBi.excluded_paths)
      ? existingBi.excluded_paths.join("\n")
      : "";

    const hwBiTypesInput = el("textarea", {
      id: "hw-bi-types",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "application/json\ntext/",
    });
    hwBiTypesInput.value = existingBi && Array.isArray(existingBi.content_types)
      ? existingBi.content_types.join("\n")
      : "";

    const hwBiExcludedField = field(
      "Excluded paths (one prefix per line)",
      hwBiExcludedInput,
      "Paths starting with these prefixes skip body inspection (e.g. /upload)."
    );
    const hwBiTypesField = field(
      "Allowed content types (one per line)",
      hwBiTypesInput,
      "Used only in Custom list mode (e.g. application/json, text/)."
    );
    const hwRulesEditor = createRulesEditor(
      existingPolicy ? existingPolicy.custom_rules : [],
      "No custom rules configured."
    );

    const hostWafCustomCheckWrap = checkboxField(
      "Customize WAF for this domain",
      hostWafCustomCheckbox,
      "Override global WAF mode, threshold, categories, body inspection, or rules just for this domain."
    );
    const hostWafDetails = el(
      "div",
      { class: "host-waf-details" },
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field("WAF mode", hwModeSelect),
        field("Anomaly threshold", hwThresholdInput),
        field("Paranoia level", hwParanoiaInput),
        field("Rule mode", hwRuleModeSelect)
      ),
      checkboxField("Override built-in categories for this domain", hwOverrideCatsCheckbox),
      hwCats.container,
      el(
        "div",
        { class: "form-grid" },
        field("Body inspection mode", hwBiModeSelect),
        field("Body inspection limit (bytes)", hwBiLimitInput)
      ),
      hwBiExcludedField,
      hwBiTypesField,
      checkboxField(
        "Inspect multipart/form-data fields & filenames (skips binary uploads)",
        hwBiMultipartCheckbox,
        "Scans form field names, values, and filenames while skipping binary file payloads."
      ),
      el(
        "div",
        { class: "section-head" },
        el("h3", { text: "Domain custom rules" }),
        hwRulesEditor.addButton
      ),
      hwRulesEditor.node
    );

    const existingTls = isEdit && host.upstream_tls ? host.upstream_tls : null;
    const hostTlsToggle = el("input", { id: "host-tls-custom", type: "checkbox" });
    hostTlsToggle.checked = Boolean(existingTls);
    const tlsSniInput = el("input", {
      id: "host-tls-sni",
      type: "text",
      spellcheck: false,
      placeholder: "backend.internal",
    });
    if (existingTls && existingTls.sni) tlsSniInput.value = existingTls.sni;
    const tlsCaInput = el("textarea", {
      id: "host-tls-ca",
      rows: "3",
      spellcheck: false,
      class: "mono",
      placeholder: "-----BEGIN CERTIFICATE-----",
    });
    if (existingTls && existingTls.ca_pem) tlsCaInput.value = existingTls.ca_pem;
    const tlsInsecureCheckbox = el("input", { id: "host-tls-insecure", type: "checkbox" });
    tlsInsecureCheckbox.checked = Boolean(existingTls && existingTls.insecure_skip_verify);
    const tlsCertInput = el("textarea", {
      id: "host-tls-cert",
      rows: "3",
      spellcheck: false,
      class: "mono",
      placeholder: "-----BEGIN CERTIFICATE-----",
    });
    if (existingTls && existingTls.client_cert_pem) tlsCertInput.value = existingTls.client_cert_pem;
    const tlsKeyInput = el("textarea", {
      id: "host-tls-key",
      rows: "3",
      spellcheck: false,
      autocomplete: "off",
      class: "mono",
      placeholder:
        existingTls && existingTls.has_client_key
          ? t("Leave empty to keep the saved private key.")
          : "-----BEGIN PRIVATE KEY-----",
    });
    const hostTlsDetails = el(
      "div",
      { class: "host-tls-details", hidden: !existingTls },
      field(
        "Custom TLS SNI",
        tlsSniInput,
        "Optional hostname sent during the HTTPS handshake with the backend."
      ),
      field(
        "Backend CA certificate (PEM)",
        tlsCaInput,
        "Optional private CA bundle used to verify the backend certificate."
      ),
      checkboxField(
        "Skip backend TLS verification (insecure)",
        tlsInsecureCheckbox,
        "Disables backend certificate and hostname checks. Prefer Backend CA when possible."
      ),
      field("mTLS client certificate (PEM)", tlsCertInput),
      field(
        existingTls && existingTls.has_client_key
          ? `${t("mTLS client private key (PEM)")} (${t("Saved")})`
          : "mTLS client private key (PEM)",
        tlsKeyInput,
        existingTls && existingTls.has_client_key
          ? "Leave empty to keep the saved private key."
          : ""
      )
    );
    hostTlsToggle.addEventListener("change", () => {
      hostTlsDetails.hidden = !hostTlsToggle.checked;
    });

    const pathRoutesList = el("div", { class: "path-routes-editor" });
    const pathRouteEmpty = el("p", {
      class: "muted",
      text: "No path routes configured. All traffic uses the default upstream.",
    });
    const pathRouteEntries = [];

    function refreshPathRouteEmpty() {
      const hasAny = pathRouteEntries.length > 0;
      if (hasAny && pathRouteEmpty.parentNode) pathRouteEmpty.remove();
      if (!hasAny && !pathRouteEmpty.parentNode) pathRoutesList.appendChild(pathRouteEmpty);
    }

    function createRouteTlsEditor(existingTls) {
      const tls = existingTls || null;
      const toggle = el("input", { type: "checkbox" });
      toggle.checked = Boolean(tls);
      const sniInput = el("input", {
        type: "text",
        spellcheck: false,
        placeholder: "backend.internal",
      });
      if (tls && tls.sni) sniInput.value = tls.sni;
      const caInput = el("textarea", {
        rows: "2",
        spellcheck: false,
        class: "mono",
        placeholder: "-----BEGIN CERTIFICATE-----",
      });
      if (tls && tls.ca_pem) caInput.value = tls.ca_pem;
      const insecureCheckbox = el("input", {
        type: "checkbox",
        class: "route-tls-insecure",
      });
      insecureCheckbox.checked = Boolean(tls && tls.insecure_skip_verify);
      const certInput = el("textarea", {
        rows: "2",
        spellcheck: false,
        class: "mono",
        placeholder: "-----BEGIN CERTIFICATE-----",
      });
      if (tls && tls.client_cert_pem) certInput.value = tls.client_cert_pem;
      const keyInput = el("textarea", {
        rows: "2",
        spellcheck: false,
        autocomplete: "off",
        class: "mono",
        placeholder:
          tls && tls.has_client_key
            ? t("Leave empty to keep the saved private key.")
            : "-----BEGIN PRIVATE KEY-----",
      });
      const details = el(
        "div",
        { class: "host-tls-details route-tls-details", hidden: !tls },
        field("Custom TLS SNI", sniInput, "Optional hostname sent during the HTTPS handshake with the backend."),
        field(
          "Backend CA certificate (PEM)",
          caInput,
          "Optional private CA bundle used to verify the backend certificate."
        ),
        checkboxField(
          "Skip backend TLS verification (insecure)",
          insecureCheckbox,
          "Disables backend certificate and hostname checks. Prefer Backend CA when possible."
        ),
        field("mTLS client certificate (PEM)", certInput),
        field(
          tls && tls.has_client_key
            ? `${t("mTLS client private key (PEM)")} (${t("Saved")})`
            : "mTLS client private key (PEM)",
          keyInput,
          tls && tls.has_client_key ? "Leave empty to keep the saved private key." : ""
        )
      );
      toggle.addEventListener("change", () => {
        details.hidden = !toggle.checked;
      });
      return {
        toggle,
        sniInput,
        caInput,
        insecureCheckbox,
        certInput,
        keyInput,
        existing: tls,
        node: el(
          "div",
          { class: "route-tls-editor" },
          checkboxField(
            "Configure custom backend TLS / mTLS for this path",
            toggle,
            "Override SNI, trust a custom backend CA, or present an mTLS client certificate to this path's pool."
          ),
          details
        ),
      };
    }

    function addPathRouteRow(route) {
      const prefixInput = el("input", {
        type: "text",
        spellcheck: false,
        class: "mono",
        placeholder: "/api",
      });
      prefixInput.value = route && route.path_prefix ? route.path_prefix : "";
      const prSchemeSelect = el(
        "select",
        null,
        el("option", { value: "http", text: "http" }),
        el("option", { value: "https", text: "https" })
      );
      prSchemeSelect.value = route && route.scheme === "https" ? "https" : "http";
      const prHostInput = el("input", {
        type: "text",
        spellcheck: false,
        placeholder: "127.0.0.1",
      });
      prHostInput.value = route && route.upstream_host ? route.upstream_host : "";
      const prPortInput = el("input", {
        type: "number",
        min: "1",
        max: "65535",
        step: "1",
        placeholder: "8080",
      });
      prPortInput.value = route && route.upstream_port != null ? String(route.upstream_port) : "";
      const prExtraInput = el("input", {
        type: "text",
        spellcheck: false,
        class: "mono",
        placeholder: "127.0.0.1:8082, 127.0.0.1:8083",
      });
      if (route && Array.isArray(route.extra_upstreams) && route.extra_upstreams.length) {
        prExtraInput.value = route.extra_upstreams.map(formatWeightedUpstream).join(", ");
      }
      const prConnectInput = el("input", {
        type: "number",
        min: "1",
        step: "1",
        placeholder: "5000",
      });
      if (route && route.connect_timeout_ms != null) prConnectInput.value = String(route.connect_timeout_ms);
      const prReadInput = el("input", {
        type: "number",
        min: "1",
        step: "1",
        placeholder: "30000",
      });
      if (route && route.read_timeout_ms != null) prReadInput.value = String(route.read_timeout_ms);
      const prWriteInput = el("input", {
        type: "number",
        min: "1",
        step: "1",
        placeholder: "30000",
      });
      if (route && route.write_timeout_ms != null) prWriteInput.value = String(route.write_timeout_ms);
      const prWeightInput = el("input", {
        type: "number",
        min: "1",
        max: "1000",
        step: "1",
        placeholder: "1",
      });
      prWeightInput.value = String(route && route.upstream_weight != null ? route.upstream_weight : 1);
      const prHttp2Checkbox = el("input", { type: "checkbox" });
      prHttp2Checkbox.checked = Boolean(route && route.upstream_http2);
      const prStripPrefixCheckbox = el("input", { type: "checkbox" });
      prStripPrefixCheckbox.checked = Boolean(route && route.strip_prefix);
      const prRewritePrefixInput = el("input", {
        type: "text",
        spellcheck: false,
        class: "mono",
        placeholder: "/v2",
      });
      if (route && route.rewrite_prefix) prRewritePrefixInput.value = route.rewrite_prefix;
      const prHostHeaderInput = el("input", {
        type: "text",
        spellcheck: false,
        placeholder: "$upstream or api.internal",
      });
      if (route && route.upstream_host_header) {
        prHostHeaderInput.value = route.upstream_host_header;
      }
      const routeTls = createRouteTlsEditor(route && route.upstream_tls ? route.upstream_tls : null);
      const entry = {
        prefixInput,
        prStripPrefixCheckbox,
        prRewritePrefixInput,
        prHostHeaderInput,
        prSchemeSelect,
        prHostInput,
        prPortInput,
        prExtraInput,
        prConnectInput,
        prReadInput,
        prWriteInput,
        prWeightInput,
        prHttp2Checkbox,
        routeTls,
        existingRoute: route || null,
        row: null,
      };
      const removeBtn = el("button", {
        type: "button",
        class: "btn btn-small btn-danger-ghost",
        text: "Remove",
        onclick: () => {
          const idx = pathRouteEntries.indexOf(entry);
          if (idx >= 0) pathRouteEntries.splice(idx, 1);
          entry.row.remove();
          refreshPathRouteEmpty();
        },
      });
      entry.row = el(
        "div",
        { class: "path-route-row" },
        el(
          "div",
          { class: "path-route-head" },
          el("span", { class: "eyebrow", text: "Path route" }),
          removeBtn
        ),
        el(
          "div",
          { class: "path-route-grid" },
          field("Path prefix", prefixInput),
          field("Scheme", prSchemeSelect),
          field("Upstream host", prHostInput),
          field("Upstream port", prPortInput)
        ),
        el(
          "div",
          { class: "form-grid" },
          field(
            "Rewrite prefix",
            prRewritePrefixInput,
            "Optional prefix prepended to the forwarded path (e.g. /v2). Enable 'Strip matched prefix' to replace the matched prefix."
          ),
          field(
            "Upstream Host header",
            prHostHeaderInput,
            "Optional override sent to the upstream. Use $upstream to forward the selected backend host:port."
          )
        ),
        checkboxField(
          "Strip matched prefix",
          prStripPrefixCheckbox,
          "Remove the matched path prefix before forwarding to the upstream."
        ),
        field(
          "Additional upstreams (host:port@weight)",
          prExtraInput,
          "Comma separated host:port or host:port@weight (weight 1–1000)."
        ),
        el(
          "div",
          { class: "form-grid form-grid-3" },
          field("Weight", prWeightInput, "Primary upstream weight (1–1000)."),
          field("Connect timeout (ms)", prConnectInput, "Default 5000 ms."),
          field("Read timeout (ms)", prReadInput, "Default 30000 ms."),
          field("Write timeout (ms)", prWriteInput, "Default 30000 ms.")
        ),
        checkboxField(
          "Upstream HTTP/2 (gRPC/h2c)",
          prHttp2Checkbox,
          "Use HTTP/2 to the upstream pool (strict h2 for gRPC; TLS uses ALPN h2)."
        ),
        routeTls.node
      );
      pathRouteEntries.push(entry);
      pathRoutesList.appendChild(entry.row);
      refreshPathRouteEmpty();
    }

    if (isEdit && Array.isArray(host.path_routes)) {
      for (const route of host.path_routes) addPathRouteRow(route);
    }
    refreshPathRouteEmpty();

    const addPathRouteBtn = el("button", {
      type: "button",
      class: "btn btn-small",
      text: "Add path route",
      onclick: () => addPathRouteRow(null),
    });
    const pathRoutesSection = el(
      "div",
      { class: "form-section" },
      el(
        "div",
        { class: "section-head" },
        el("h3", { text: "Path-based routing" }),
        addPathRouteBtn
      ),
      el("p", {
        class: "hint",
        text: "Route specific URL prefixes (e.g. /api, /static) to separate upstream pools. Longest prefix wins.",
      }),
      pathRoutesList
    );

    const errorNode = el("p", { class: "field-error", role: "alert", hidden: true });

    const redirectSection = el(
      "div",
      { class: "form-section" },
      field(
        "Redirect target URL",
        redirectToInput,
        "Destination starting with http:// or https://."
      ),
      field("Redirect status", redirectStatusSelect),
      checkboxField(
        "Preserve request path and query string",
        redirectPreservePathCheckbox,
        "Append the original path and query string to the redirect target URL."
      )
    );

    const upstreamSection = el(
      "div",
      { class: "form-section" },
      el(
        "div",
        { class: "form-grid form-grid-upstream" },
        field("Upstream scheme", schemeSelect, "Protocol used to contact the upstream service."),
        field("Upstream host", hostInput, "Hostname or IP address of the backend."),
        field("Upstream port", portInput, "1–65535.")
      ),
      el(
        "div",
        { class: "form-grid" },
        field(
          "Upstream Host header",
          upstreamHostHeaderInput,
          "Optional override sent to the upstream. Use $upstream to forward the selected backend host:port."
        ),
        field("Load balancing algorithm", lbAlgorithmSelect)
      ),
      el(
        "div",
        { class: "form-grid" },
        field(
          "Passive max fails",
          passiveMaxFailsInput,
          "Eject an endpoint after consecutive 502/503/504 responses (leave empty to disable)."
        ),
        field(
          "Passive fail timeout (s)",
          passiveFailTimeoutInput,
          "Seconds before an ejected endpoint is tried again (default 30)."
        )
      ),
      checkboxField(
        "Upstream HTTP/2 (gRPC/h2c)",
        upstreamHttp2Checkbox,
        "Use HTTP/2 to the upstream pool (strict h2 for gRPC; TLS uses ALPN h2)."
      ),
      field(
        "Additional upstreams (host:port@weight, one per line)",
        extraUpstreamsInput,
        "Optional failover/load-balanced backend targets (weight 1–1000)."
      ),
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field("Connect timeout (ms)", connectTimeoutInput, "Default 5000 ms."),
        field("Read timeout (ms)", readTimeoutInput, "Default 30000 ms."),
        field("Write timeout (ms)", writeTimeoutInput, "Default 30000 ms.")
      ),
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field("Health check interval (s)", healthCheckInput),
        field("HTTP health check path", healthCheckPathInput),
        field("HTTP health check status", healthCheckStatusInput)
      ),
      field("HTTP health check Host header", healthCheckHostInput),
      pathRoutesSection,
      checkboxField(
        "Configure custom backend TLS / mTLS",
        hostTlsToggle,
        "Override SNI, trust a custom backend CA, or present an mTLS client certificate to HTTPS upstreams."
      ),
      hostTlsDetails
    );

    const form = el(
      "form",
      { novalidate: true, class: "form-body host-form" },
      field("Domains", domainsInput, "Comma or newline separated hostnames routed to this upstream."),
      field(
        "Host type",
        hostTypeSelect,
        "Choose whether this host proxies to an upstream, issues an HTTP redirect, or returns 404."
      ),
      checkboxField(
        "Force HTTPS redirect",
        forceHttpsCheckbox,
        "Redirect plain HTTP requests to HTTPS using the configured redirect status."
      ),
      redirectSection,
      upstreamSection,
      checkboxField(
        "Enable SSL certificate",
        sslCheckbox,
        "Serve HTTPS for these domains using a certificate."
      ),
      sslDetails,
      checkboxField(
        "Configure custom request & response headers",
        customHeadersToggle,
        "Add or remove headers forwarded to the backend or returned to the client."
      ),
      customHeadersDetails,
      checkboxField(
        "Enable CORS",
        corsEnabledCheckbox,
        "Handle CORS headers and OPTIONS preflight requests for this host."
      ),
      corsDetails,
      checkboxField(
        "Proxy host enabled",
        enabledCheckbox,
        "When disabled, requests for these domains are not proxied and fall back to the default route."
      ),
      checkboxField(
        "WAF protection enabled",
        wafCheckbox,
        "Apply WAF inspection and rate limiting to requests for this host."
      ),
      hostWafCustomCheckWrap,
      hostWafDetails,
      checkboxField(
        "JS Challenge enabled",
        challengeCheckbox,
        "Require browser Proof-of-Work verification for all visitors to this host (when global JS Challenge is enabled)."
      ),
      field(
        "Max request body (bytes)",
        maxBodyInput,
        "Optional per-host override in bytes. Leave empty to use global setting."
      ),
      errorNode
    );

    function syncHostTypeControls() {
      const kind = hostTypeSelect.value;
      redirectSection.hidden = kind !== "redirect";
      upstreamSection.hidden = kind !== "proxy";
    }
    hostTypeSelect.addEventListener("change", syncHostTypeControls);
    syncHostTypeControls();

    function syncSslControls() {
      const enabled = sslCheckbox.checked;
      const source = certSourceSelect.value;
      sslDetails.hidden = !enabled;
      letsencryptNote.hidden = !enabled || source !== "letsencrypt";
      manualCertField.hidden = !enabled || source !== "manual";
      const needsUpload =
        enabled && source === "manual" && manualCertSelect.value === "__new__";
      manualFields.hidden = !needsUpload;
    }
    sslCheckbox.addEventListener("change", syncSslControls);
    certSourceSelect.addEventListener("change", syncSslControls);
    manualCertSelect.addEventListener("change", syncSslControls);
    function syncHostWafControls() {
      const wafOn = wafCheckbox.checked;
      hostWafCustomCheckWrap.hidden = !wafOn;
      const customOn = wafOn && hostWafCustomCheckbox.checked;
      hostWafDetails.hidden = !customOn;
      hwCats.container.hidden = !customOn || !hwOverrideCatsCheckbox.checked || hwRuleModeSelect.value === "custom_only";
      const biMode = hwBiModeSelect.value;
      hwBiExcludedField.hidden = !biMode || biMode === "off";
      hwBiTypesField.hidden = biMode !== "custom";
    }
    wafCheckbox.addEventListener("change", syncHostWafControls);
    hostWafCustomCheckbox.addEventListener("change", syncHostWafControls);
    hwOverrideCatsCheckbox.addEventListener("change", syncHostWafControls);
    hwRuleModeSelect.addEventListener("change", syncHostWafControls);
    hwBiModeSelect.addEventListener("change", syncHostWafControls);
    syncHostWafControls();
    syncSslControls();

    let closed = false;
    const modal = openModal({
      title: isEdit ? "Edit proxy host" : "Add proxy host",
      bodyNode: form,
      onClose: () => {
        closed = true;
      },
      footer: (close) => [
        el("button", { type: "button", class: "btn", text: "Cancel", onclick: close }),
        el("button", {
          type: "button",
          class: "btn btn-primary",
          text: isEdit ? "Save host" : "Create host",
          "data-save": "true",
          onclick: () => {
            submitHost();
          },
        }),
      ],
    });

    const saveButton = modal.dialog.querySelector('[data-save="true"]');

    async function submitHost() {
      setFieldError(errorNode, "");
      const domains = parseList(domainsInput.value);
      if (!domains.length) {
        setFieldError(errorNode, "Enter at least one domain.");
        domainsInput.focus();
        return;
      }
      const hostType = hostTypeSelect.value;
      let redirectTo = null;
      const redirectStatus = Number(redirectStatusSelect.value) || 301;
      if (hostType === "redirect") {
        redirectTo = redirectToInput.value.trim();
        if (!/^https?:\/\/\S+$/.test(redirectTo) || /[\r\n]/.test(redirectTo)) {
          setFieldError(
            errorNode,
            "Redirect target URL must start with http:// or https:// and contain no whitespace."
          );
          redirectToInput.focus();
          return;
        }
      }
      let upstreamHost = "";
      let port = 0;
      if (hostType === "proxy") {
        upstreamHost = hostInput.value.trim();
        if (!upstreamHost) {
          setFieldError(errorNode, "Enter the upstream host.");
          hostInput.focus();
          return;
        }
        const portRaw = portInput.value.trim();
        port = Number(portRaw);
        if (!portRaw || !Number.isInteger(port) || port < 1 || port > 65535) {
          setFieldError(errorNode, "Upstream port must be an integer between 1 and 65535.");
          portInput.focus();
          return;
        }
      }
      const upstreamHostHeader = upstreamHostHeaderInput.value.trim() || null;
      if (upstreamHostHeader && /\s/.test(upstreamHostHeader)) {
        setFieldError(errorNode, "Upstream Host header must not contain whitespace.");
        upstreamHostHeaderInput.focus();
        return;
      }
      const sslEnabled = sslCheckbox.checked;
      const source = certSourceSelect.value;
      if (sslEnabled && source === "manual") {
        if (!manualCertSelect.value) {
          setFieldError(errorNode, "Select a manual certificate or upload a new one.");
          manualCertSelect.focus();
          return;
        }
        if (manualCertSelect.value === "__new__") {
          if (!manualCertInput.value.trim()) {
            setFieldError(errorNode, "Paste the manual certificate PEM.");
            manualCertInput.focus();
            return;
          }
          if (!manualKeyInput.value.trim()) {
            setFieldError(errorNode, "Paste the manual private key PEM.");
            manualKeyInput.focus();
            return;
          }
        }
      }

      let maxBodyBytes = null;
      if (maxBodyInput.value.trim() !== "") {
        maxBodyBytes = Number(maxBodyInput.value.trim());
        if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 1) {
          setFieldError(errorNode, "Max request body must be a positive integer or left empty.");
          maxBodyInput.focus();
          return;
        }
      }

      const extraUpstreams = [];
      const extraLines = String(extraUpstreamsInput.value || "")
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean);
      for (const line of extraLines) {
        const parsed = parseWeightedUpstreamEntry(line);
        if (!parsed.value) {
          setFieldError(errorNode, parsed.error);
          extraUpstreamsInput.focus();
          return;
        }
        extraUpstreams.push(parsed.value);
      }

      const parseOptPositiveInt = (input) => {
        const raw = input.value.trim();
        if (raw === "") return null;
        const num = Number(raw);
        if (!Number.isInteger(num) || num < 1) {
          setFieldError(errorNode, "Timeout and health check values must be positive integers or left empty.");
          input.focus();
          return undefined;
        }
        return num;
      };
      const connectTimeoutMs = parseOptPositiveInt(connectTimeoutInput);
      if (connectTimeoutMs === undefined) return;
      const readTimeoutMs = parseOptPositiveInt(readTimeoutInput);
      if (readTimeoutMs === undefined) return;
      const writeTimeoutMs = parseOptPositiveInt(writeTimeoutInput);
      if (writeTimeoutMs === undefined) return;
      const healthCheckIntervalSecs = parseOptPositiveInt(healthCheckInput);
      if (healthCheckIntervalSecs === undefined) return;
      const passiveMaxFails = parseOptPositiveInt(passiveMaxFailsInput);
      if (passiveMaxFails === undefined) return;
      const passiveFailTimeoutSecs = parseOptPositiveInt(passiveFailTimeoutInput);
      if (passiveFailTimeoutSecs === undefined) return;

      const parseHeaderRuleLines = (input) => {
        const out = [];
        const lines = String(input.value || "")
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean);
        for (const line of lines) {
          const sep = line.indexOf(":");
          if (sep <= 0) {
            setFieldError(errorNode, "Header rule must be in 'Name: Value' format.");
            input.focus();
            return undefined;
          }
          const name = line.slice(0, sep).trim();
          const value = line.slice(sep + 1).trim();
          if (!/^[A-Za-z0-9-]+$/.test(name)) {
            setFieldError(errorNode, "Invalid header name.");
            input.focus();
            return undefined;
          }
          out.push({ name, value });
        }
        return out;
      };
      const parseHeaderNameLines = (input) => {
        const out = [];
        const lines = String(input.value || "")
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean);
        for (const name of lines) {
          if (!/^[A-Za-z0-9-]+$/.test(name)) {
            setFieldError(errorNode, "Invalid header name.");
            input.focus();
            return undefined;
          }
          out.push(name);
        }
        return out;
      };
      let customHeaders = {
        set_request_headers: [],
        remove_request_headers: [],
        set_response_headers: [],
        remove_response_headers: [],
      };
      if (customHeadersToggle.checked) {
        const sReq = parseHeaderRuleLines(setReqHeadersInput);
        if (sReq === undefined) return;
        const rReq = parseHeaderNameLines(removeReqHeadersInput);
        if (rReq === undefined) return;
        const sResp = parseHeaderRuleLines(setRespHeadersInput);
        if (sResp === undefined) return;
        const rResp = parseHeaderNameLines(removeRespHeadersInput);
        if (rResp === undefined) return;
        customHeaders = {
          set_request_headers: sReq,
          remove_request_headers: rReq,
          set_response_headers: sResp,
          remove_response_headers: rResp,
        };
      }

      const corsEnabled = corsEnabledCheckbox.checked;
      const corsOrigins = parseList(corsOriginsInput.value);
      const corsMethods = parseList(corsMethodsInput.value).map((m) => m.toUpperCase());
      const corsHeaders = parseList(corsHeadersInput.value);
      const corsExpose = parseList(corsExposeInput.value);
      const corsCredentials = corsCredentialsCheckbox.checked;
      let corsMaxAge = null;
      if (corsMaxAgeInput.value.trim() !== "") {
        corsMaxAge = Number(corsMaxAgeInput.value.trim());
        if (!Number.isInteger(corsMaxAge) || corsMaxAge < 0) {
          setFieldError(
            errorNode,
            "CORS preflight max age must be a non-negative integer or left empty."
          );
          corsMaxAgeInput.focus();
          return;
        }
      }
      if (corsEnabled) {
        if (!corsOrigins.length) {
          setFieldError(errorNode, "Enter at least one allowed CORS origin.");
          corsOriginsInput.focus();
          return;
        }
        if (corsCredentials && corsOrigins.includes("*")) {
          setFieldError(
            errorNode,
            "CORS allow credentials cannot be combined with wildcard '*' origin."
          );
          corsCredentialsCheckbox.focus();
          return;
        }
      }
      const corsConfig = {
        enabled: corsEnabled,
        allowed_origins: corsOrigins,
        allowed_methods: corsMethods.length
          ? corsMethods
          : ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allowed_headers: corsHeaders,
        expose_headers: corsExpose,
        allow_credentials: corsCredentials,
        max_age_secs: corsMaxAge,
      };

      let healthCheckHttp = null;
      const healthCheckPath = healthCheckPathInput.value.trim();
      if (healthCheckPath) {
        if (!healthCheckPath.startsWith("/") || /\s/.test(healthCheckPath)) {
          setFieldError(errorNode, "HTTP health check path must start with '/' and contain no spaces.");
          healthCheckPathInput.focus();
          return;
        }
        let healthCheckStatus = null;
        if (healthCheckStatusInput.value.trim() !== "") {
          healthCheckStatus = Number(healthCheckStatusInput.value.trim());
          if (
            !Number.isInteger(healthCheckStatus) ||
            healthCheckStatus < 100 ||
            healthCheckStatus > 599
          ) {
            setFieldError(errorNode, "HTTP health check status must be between 100 and 599 or left empty.");
            healthCheckStatusInput.focus();
            return;
          }
        }
        const healthCheckHost = healthCheckHostInput.value.trim();
        if (healthCheckHost && /\s/.test(healthCheckHost)) {
          setFieldError(errorNode, "HTTP health check Host header must not contain whitespace.");
          healthCheckHostInput.focus();
          return;
        }
        healthCheckHttp = {
          path: healthCheckPath,
          expected_status: healthCheckStatus,
          host: healthCheckHost || null,
        };
      }

      let wafPolicy = null;
      if (wafCheckbox.checked && hostWafCustomCheckbox.checked) {
        let hwThreshold = null;
        if (hwThresholdInput.value.trim() !== "") {
          hwThreshold = Number(hwThresholdInput.value.trim());
          if (!Number.isInteger(hwThreshold) || hwThreshold < 1) {
            setFieldError(errorNode, "Anomaly threshold must be a positive integer.");
            hwThresholdInput.focus();
            return;
          }
        }
        let hwParanoia = null;
        if (hwParanoiaInput.value.trim() !== "") {
          hwParanoia = Number(hwParanoiaInput.value.trim());
          if (!Number.isInteger(hwParanoia) || hwParanoia < 1 || hwParanoia > 4) {
            setFieldError(errorNode, "Paranoia level must be an integer between 1 and 4.");
            hwParanoiaInput.focus();
            return;
          }
        }
        let hwBiLimit = null;
        if (hwBiLimitInput.value.trim() !== "") {
          hwBiLimit = Number(hwBiLimitInput.value.trim());
          if (!Number.isInteger(hwBiLimit) || hwBiLimit < 1 || hwBiLimit > 10485760) {
            setFieldError(errorNode, "Body inspection limit must be between 1 and 10485760 bytes or left empty.");
            hwBiLimitInput.focus();
            return;
          }
        }
        let hwBodyInspection = null;
        if (hwBiModeSelect.value !== "") {
          const parsedBi = validateBodyInspectionInputs(hwBiExcludedInput, hwBiTypesInput, errorNode);
          if (!parsedBi) return;
          hwBodyInspection = {
            mode: hwBiModeSelect.value,
            content_types: parsedBi.contentTypes,
            excluded_paths: parsedBi.excludedPaths,
            inspect_multipart: hwBiMultipartCheckbox.checked,
          };
        }
        let hwRules;
        try {
          hwRules = hwRulesEditor.collect();
        } catch (err) {
          setFieldError(errorNode, err.message);
          return;
        }
        wafPolicy = {
          mode: hwModeSelect.value || null,
          threshold: hwThreshold,
          paranoia_level: hwParanoia,
          rule_mode: hwRuleModeSelect.value || null,
          disabled_builtin_categories: hwOverrideCatsCheckbox.checked ? hwCats.getDisabled() : null,
          custom_rules: hwRules,
          body_inspection_limit_bytes: hwBiLimit,
          body_inspection: hwBodyInspection,
        };
      }

      const pathRoutes = [];
      const seenPrefixes = new Set();
      for (const entry of pathRouteEntries) {
        const prefixRaw = entry.prefixInput.value.trim();
        if (!prefixRaw.startsWith("/") || /[\s?#]/.test(prefixRaw)) {
          setFieldError(errorNode, "Path route prefix must start with '/'.");
          entry.prefixInput.focus();
          return;
        }
        const normalizedPrefix = prefixRaw.replace(/\/+$/, "") || "/";
        if (seenPrefixes.has(normalizedPrefix)) {
          setFieldError(errorNode, "Duplicate path route prefix.");
          entry.prefixInput.focus();
          return;
        }
        seenPrefixes.add(normalizedPrefix);
        const prHost = entry.prHostInput.value.trim();
        if (!prHost) {
          setFieldError(errorNode, "Path route upstream host is required.");
          entry.prHostInput.focus();
          return;
        }
        const prPortRaw = entry.prPortInput.value.trim();
        const prPort = Number(prPortRaw);
        if (!prPortRaw || !Number.isInteger(prPort) || prPort < 1 || prPort > 65535) {
          setFieldError(errorNode, "Path route upstream port must be an integer between 1 and 65535.");
          entry.prPortInput.focus();
          return;
        }
        const prExtras = [];
        const prExtraTokens = parseList(entry.prExtraInput.value);
        for (const token of prExtraTokens) {
          const parsed = parseWeightedUpstreamEntry(token);
          if (!parsed.value) {
            setFieldError(errorNode, parsed.error);
            entry.prExtraInput.focus();
            return;
          }
          prExtras.push(parsed.value);
        }
        const prWeightRaw = entry.prWeightInput.value.trim() || "1";
        const prWeight = Number(prWeightRaw);
        if (!Number.isInteger(prWeight) || prWeight < 1 || prWeight > 1000) {
          setFieldError(errorNode, "Path route upstream weight must be an integer between 1 and 1000.");
          entry.prWeightInput.focus();
          return;
        }
        const prConnect = parseOptPositiveInt(entry.prConnectInput);
        if (prConnect === undefined) return;
        const prRead = parseOptPositiveInt(entry.prReadInput);
        if (prRead === undefined) return;
        const prWrite = parseOptPositiveInt(entry.prWriteInput);
        if (prWrite === undefined) return;
        let prTls = null;
        if (entry.routeTls.toggle.checked) {
          const prSni = entry.routeTls.sniInput.value.trim() || null;
          const prCaPem = entry.routeTls.caInput.value.trim() || null;
          const prInsecure = entry.routeTls.insecureCheckbox.checked;
          const prClientCert = entry.routeTls.certInput.value.trim() || null;
          const prClientKey = entry.routeTls.keyInput.value.trim() || null;
          const hasSavedKey = Boolean(entry.routeTls.existing && entry.routeTls.existing.has_client_key);
          if ((prClientCert && !prClientKey && !hasSavedKey) || (!prClientCert && prClientKey)) {
            setFieldError(errorNode, "Both client certificate and private key are required for mTLS.");
            (prClientCert ? entry.routeTls.keyInput : entry.routeTls.certInput).focus();
            return;
          }
          if (prSni || prCaPem || prClientCert || prClientKey || prInsecure) {
            prTls = {
              sni: prSni,
              ca_pem: prCaPem,
              client_cert_pem: prClientCert,
              client_key_pem: prClientKey,
              insecure_skip_verify: prInsecure,
            };
          }
        }
        const prRewritePrefix = entry.prRewritePrefixInput.value.trim() || null;
        if (prRewritePrefix && (!prRewritePrefix.startsWith("/") || /[\s?#]/.test(prRewritePrefix))) {
          setFieldError(
            errorNode,
            "Path route rewrite prefix must start with '/' and contain no whitespace, '?' or '#'."
          );
          entry.prRewritePrefixInput.focus();
          return;
        }
        const prHostHeader = entry.prHostHeaderInput.value.trim() || null;
        if (prHostHeader && /\s/.test(prHostHeader)) {
          setFieldError(errorNode, "Upstream Host header must not contain whitespace.");
          entry.prHostHeaderInput.focus();
          return;
        }
        pathRoutes.push({
          path_prefix: normalizedPrefix,
          strip_prefix: entry.prStripPrefixCheckbox.checked,
          rewrite_prefix: prRewritePrefix,
          upstream_host_header: prHostHeader,
          scheme: entry.prSchemeSelect.value === "https" ? "https" : "http",
          upstream_host: prHost,
          upstream_port: prPort,
          upstream_weight: prWeight,
          upstream_http2: entry.prHttp2Checkbox.checked,
          extra_upstreams: prExtras,
          connect_timeout_ms: prConnect,
          read_timeout_ms: prRead,
          write_timeout_ms: prWrite,
          upstream_tls: prTls,
        });
      }

      let upstreamTls = null;
      if (hostTlsToggle.checked) {
        const sni = tlsSniInput.value.trim() || null;
        const caPem = tlsCaInput.value.trim() || null;
        const insecureSkipVerify = tlsInsecureCheckbox.checked;
        const clientCertPem = tlsCertInput.value.trim() || null;
        const clientKeyPem = tlsKeyInput.value.trim() || null;
        const hasSavedKey = Boolean(existingTls && existingTls.has_client_key);
        if ((clientCertPem && !clientKeyPem && !hasSavedKey) || (!clientCertPem && clientKeyPem)) {
          setFieldError(errorNode, "Both client certificate and private key are required for mTLS.");
          (clientCertPem ? tlsKeyInput : tlsCertInput).focus();
          return;
        }
        if (sni || caPem || clientCertPem || clientKeyPem || insecureSkipVerify) {
          upstreamTls = {
            sni: sni,
            ca_pem: caPem,
            client_cert_pem: clientCertPem,
            client_key_pem: clientKeyPem,
            insecure_skip_verify: insecureSkipVerify,
          };
        }
      }

      const basePayload = (certificateId) => ({
        domains: domains,
        host_type: hostType,
        force_https: forceHttpsCheckbox.checked,
        redirect_to: hostType === "redirect" ? redirectTo : null,
        redirect_status: redirectStatus,
        redirect_preserve_path: redirectPreservePathCheckbox.checked,
        scheme: schemeSelect.value === "https" ? "https" : "http",
        upstream_host: hostType === "proxy" ? upstreamHost : "",
        upstream_port: hostType === "proxy" ? port : 0,
        upstream_weight: isEdit ? (host.upstream_weight ?? 1) : 1,
        upstream_http2: upstreamHttp2Checkbox.checked,
        upstream_host_header: upstreamHostHeader,
        lb_algorithm: lbAlgorithmSelect.value || "weighted_round_robin",
        passive_max_fails: passiveMaxFails,
        passive_fail_timeout_secs: passiveFailTimeoutSecs,
        extra_upstreams: hostType === "proxy" ? extraUpstreams : [],
        connect_timeout_ms: connectTimeoutMs,
        read_timeout_ms: readTimeoutMs,
        write_timeout_ms: writeTimeoutMs,
        health_check_interval_secs: healthCheckIntervalSecs,
        health_check_http: healthCheckHttp,
        certificate_id: certificateId || null,
        waf_enabled: wafCheckbox.checked,
        challenge_enabled: challengeCheckbox.checked,
        waf_policy: wafPolicy,
        enabled: enabledCheckbox.checked,
        max_request_body_bytes: maxBodyBytes,
        path_routes: hostType === "proxy" ? pathRoutes : [],
        upstream_tls: hostType === "proxy" ? upstreamTls : null,
        custom_headers: customHeaders,
        cors: corsConfig,
      });
      const saveHost = async (certificateId) => {
        const payload = basePayload(certificateId);
        if (isEdit) {
          await api(`/api/hosts/${encodeURIComponent(host.id)}`, { method: "PUT", body: payload });
        } else {
          await api("/api/hosts", { method: "POST", body: payload });
        }
      };

      const oldCert =
        isEdit && host.certificate_id
          ? certs.find((cert) => cert.id === host.certificate_id) || null
          : null;
      const detachOldCertificate = async (cert) => {
        const shared = state.hosts.some(
          (item) => item.id !== host.id && item.certificate_id === cert.id
        );
        if (shared) {
          throw new Error(
            tf(
              "Existing certificate ({cert}) is also used by another host. Change that host first or manage it on SSL Certificates.",
              { cert: certOptionText(cert) }
            )
          );
        }
        await saveHost(null);
        await api(`/api/certificates/${encodeURIComponent(cert.id)}`, { method: "DELETE" });
      };

      let certificateId = null;
      let createdCertId = null;
      const idleLabel = isEdit ? "Save host" : "Create host";
      setPending(saveButton, true, "Saving…", idleLabel);
      try {
        if (sslEnabled) {
          if (source === "manual") {
            const selected = manualCertSelect.value;
            if (selected === "__new__") {
              if (oldCert && certsOverlapDomains(oldCert, domains)) {
                await detachOldCertificate(oldCert);
              }
              const created = await api("/api/certificates/upload", {
                method: "POST",
                body: {
                  domains: domains,
                  cert_pem: manualCertInput.value,
                  key_pem: manualKeyInput.value,
                },
              });
              createdCertId = created.id;
              certificateId = created.id;
            } else {
              certificateId = selected;
            }
          } else {
            const reusable = certs.find(
              (cert) =>
                cert.source === "acme" &&
                (cert.status === "active" || cert.status === "pending") &&
                certCoversDomains(cert, domains)
            );
            if (reusable) {
              certificateId = reusable.id;
            } else {
              const conflict = certs.find(
                (cert) =>
                  (cert.status === "active" || cert.status === "pending") &&
                  certsOverlapDomains(cert, domains) &&
                  !(oldCert && cert.id === oldCert.id)
              );
              if (conflict) {
                throw new Error(
                  tf(
                    "A certificate already covers one of these domains ({cert}). Delete it on SSL Certificates or choose Manual SSL certificate.",
                    { cert: certOptionText(conflict) }
                  )
                );
              }
              const created = await api("/api/certificates/acme", {
                method: "POST",
                body: { domains: domains },
              });
              createdCertId = created.id;
              if (oldCert && certsOverlapDomains(oldCert, domains)) {
                await detachOldCertificate(oldCert);
              }
              certificateId = created.id;
            }
          }
        }
        await saveHost(certificateId);
        toast(isEdit ? "Proxy host updated." : "Proxy host created.", "ok");
        closed = true;
        modal.close();
        if (typeof onSaved === "function") {
          void Promise.resolve(onSaved()).catch(() => {});
        }
      } catch (err) {
        if (err && err.status === 401) return;
        if (createdCertId) {
          try {
            await api(`/api/certificates/${encodeURIComponent(createdCertId)}`, {
              method: "DELETE",
            });
          } catch (cleanupErr) {
            /* best-effort cleanup */
          }
        }
        if (!closed) {
          setFieldError(errorNode, err && err.message ? err.message : "Failed to save proxy host.");
        }
      } finally {
        if (!closed) setPending(saveButton, false, "Saving…", idleLabel);
      }
    }

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      submitHost();
    });
  }

  async function renderHosts(mount, seq) {
    const alertSlot = el("div", { class: "view-alert", role: "alert", hidden: true });
    const listBody = el("div", { class: "panel-body-flush" });

    const panel = el("section", { class: "panel", "aria-labelledby": "hosts-title" });
    panel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Routing" }),
          el("h2", { id: "hosts-title", text: "Configured proxy hosts" })
        )
      )
    );
    panel.appendChild(alertSlot);
    panel.appendChild(listBody);

    const addButton = el("button", {
      type: "button",
      class: "btn btn-primary",
      text: "Add proxy host",
      onclick: () => openHostModal(null, () => reload()),
    });

    mount.appendChild(
      pageHeader(
        "Routing",
        "Proxy Hosts",
        "Map domains to upstream services and toggle WAF per host.",
        addButton
      )
    );
    const body = el("div", { class: "view-body" });
    body.appendChild(panel);
    mount.appendChild(body);

    async function load(initial) {
      if (initial) {
        clear(listBody);
        listBody.appendChild(loadingBlock("Loading proxy hosts…"));
      }
      let hostData;
      let certData;
      try {
        const results = await Promise.all([api("/api/hosts"), api("/api/certificates")]);
        hostData = results[0];
        certData = results[1];
      } catch (err) {
        if (seq !== state.renderSeq || err.status === 401) return;
        clear(listBody);
        listBody.appendChild(errorBlock(err.message || "Failed to load proxy hosts.", () => navigate("hosts")));
        return;
      }
      if (seq !== state.renderSeq) return;
      const hosts = Array.isArray(hostData) ? hostData : [];
      const certs = Array.isArray(certData) ? certData : [];
      state.hosts = hosts;
      state.certs = certs;
      clear(listBody);
      if (!hosts.length) {
        listBody.appendChild(
          el(
            "div",
            { class: "empty-state" },
            el("span", { class: "empty-mark", "aria-hidden": "true", text: "00" }),
            el("p", { text: "No proxy hosts configured." }),
            el("p", { class: "muted", text: "Add a host to route a domain to an upstream service." }),
            el("button", {
              type: "button",
              class: "btn btn-primary",
              text: "Add proxy host",
              onclick: () => openHostModal(null, () => reload()),
            })
          )
        );
        return;
      }
      listBody.appendChild(
        hostTable(hosts, certs, {
          onToggle: async (host) => {
            const nextEnabled = host.enabled === false;
            try {
              await api(`/api/hosts/${encodeURIComponent(host.id)}`, {
                method: "PUT",
                body: {
                  domains: host.domains,
                  host_type: host.host_type || "proxy",
                  force_https: Boolean(host.force_https),
                  redirect_to: host.redirect_to || null,
                  redirect_status: host.redirect_status ?? 301,
                  redirect_preserve_path: host.redirect_preserve_path !== false,
                  scheme: host.scheme || "http",
                  upstream_host: host.upstream_host || "",
                  upstream_port: host.upstream_port ?? 0,
                  upstream_weight: host.upstream_weight ?? 1,
                  upstream_http2: host.upstream_http2 === true,
                  upstream_host_header: host.upstream_host_header || null,
                  lb_algorithm: host.lb_algorithm || "weighted_round_robin",
                  passive_max_fails: host.passive_max_fails ?? null,
                  passive_fail_timeout_secs: host.passive_fail_timeout_secs ?? null,
                  extra_upstreams: Array.isArray(host.extra_upstreams) ? host.extra_upstreams : [],
                  connect_timeout_ms: host.connect_timeout_ms ?? null,
                  read_timeout_ms: host.read_timeout_ms ?? null,
                  write_timeout_ms: host.write_timeout_ms ?? null,
                  health_check_interval_secs: host.health_check_interval_secs ?? null,
                  health_check_http: host.health_check_http ?? null,
                  certificate_id: host.certificate_id || null,
                  waf_enabled: Boolean(host.waf_enabled),
                  challenge_enabled: Boolean(host.challenge_enabled),
                  waf_policy: host.waf_policy || null,
                  enabled: nextEnabled,
                  max_request_body_bytes: host.max_request_body_bytes ?? null,
                  custom_headers: host.custom_headers || {
                    set_request_headers: [],
                    remove_request_headers: [],
                    set_response_headers: [],
                    remove_response_headers: [],
                  },
                  cors: host.cors || {
                    enabled: false,
                    allowed_origins: [],
                    allowed_methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
                    allowed_headers: [],
                    expose_headers: [],
                    allow_credentials: false,
                    max_age_secs: null,
                  },
                  path_routes: Array.isArray(host.path_routes)
                    ? host.path_routes.map((pr) => ({
                        path_prefix: pr.path_prefix,
                        strip_prefix: Boolean(pr.strip_prefix),
                        rewrite_prefix: pr.rewrite_prefix || null,
                        upstream_host_header: pr.upstream_host_header || null,
                        scheme: pr.scheme || "http",
                        upstream_host: pr.upstream_host,
                        upstream_port: pr.upstream_port,
                        upstream_weight: pr.upstream_weight ?? 1,
                        upstream_http2: pr.upstream_http2 === true,
                        extra_upstreams: Array.isArray(pr.extra_upstreams) ? pr.extra_upstreams : [],
                        connect_timeout_ms: pr.connect_timeout_ms ?? null,
                        read_timeout_ms: pr.read_timeout_ms ?? null,
                        write_timeout_ms: pr.write_timeout_ms ?? null,
                        upstream_tls: pr.upstream_tls
                          ? {
                              sni: pr.upstream_tls.sni || null,
                              ca_pem: pr.upstream_tls.ca_pem || null,
                              client_cert_pem: pr.upstream_tls.client_cert_pem || null,
                              client_key_pem: null,
                              insecure_skip_verify: Boolean(pr.upstream_tls.insecure_skip_verify),
                            }
                          : null,
                      }))
                    : [],
                  upstream_tls: host.upstream_tls
                    ? {
                        sni: host.upstream_tls.sni || null,
                        ca_pem: host.upstream_tls.ca_pem || null,
                        client_cert_pem: host.upstream_tls.client_cert_pem || null,
                        client_key_pem: null,
                        insecure_skip_verify: Boolean(host.upstream_tls.insecure_skip_verify),
                      }
                    : null,
                },
              });
              toast(nextEnabled ? "Proxy host enabled." : "Proxy host disabled.", "ok");
              setAlert(alertSlot, "", "error");
              await reload();
            } catch (err) {
              if (err.status === 401) return;
              setAlert(alertSlot, err.message || "Failed to update proxy host.", "error");
            }
          },
          onEdit: (host) => openHostModal(host, () => reload()),
          onDelete: async (host) => {
            const domains = Array.isArray(host.domains) ? host.domains.join(", ") : host.id;
            const confirmed = await confirmDialog({
              title: "Delete proxy host",
              message: tf(
                "Remove the route for {domains}? Requests for these domains will fall back to the default route.",
                { domains: domains }
              ),
              confirmLabel: "Delete host",
            });
            if (!confirmed) return;
            try {
              await api(`/api/hosts/${encodeURIComponent(host.id)}`, { method: "DELETE" });
              toast("Proxy host deleted.", "ok");
              setAlert(alertSlot, "", "error");
              await reload();
            } catch (err) {
              if (err.status === 401) return;
              setAlert(alertSlot, err.message || "Failed to delete proxy host.", "error");
            }
          },
        })
      );
    }

    function reload() {
      setAlert(alertSlot, "", "error");
      return load(false);
    }

    await load(true);
  }

  /* ---------- SSL Certificates ---------- */

  function uploadCertPanel(requestRefresh) {
    const panel = el("section", { class: "panel", "aria-labelledby": "upload-title" });
    panel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Custom" }),
          el("h2", { id: "upload-title", text: "Upload certificate" })
        )
      )
    );

    const domainsInput = el("textarea", {
      id: "upload-domains",
      rows: "2",
      required: true,
      spellcheck: false,
      placeholder: "example.com, www.example.com",
    });
    const certInput = el("textarea", {
      id: "upload-cert",
      rows: "5",
      required: true,
      spellcheck: false,
      autocomplete: "off",
      class: "mono",
      placeholder: "-----BEGIN CERTIFICATE-----",
    });
    const keyInput = el("textarea", {
      id: "upload-key",
      rows: "5",
      required: true,
      spellcheck: false,
      autocomplete: "off",
      class: "mono",
      placeholder: "-----BEGIN PRIVATE KEY-----",
    });
    const errorNode = el("p", { class: "field-error", role: "alert", hidden: true });
    const submit = el("button", { type: "submit", class: "btn btn-primary", text: "Upload certificate" });

    const form = el(
      "form",
      { class: "form-body", novalidate: true },
      field("Domains", domainsInput, "Comma or newline separated. Must match the certificate SANs."),
      field("Certificate PEM", certInput, "Public certificate chain in PEM format."),
      field("Private key PEM", keyInput, "Key material is sent once and never returned by the API."),
      errorNode,
      el("div", { class: "form-actions" }, submit)
    );

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      setFieldError(errorNode, "");
      const domains = parseList(domainsInput.value);
      if (!domains.length) {
        setFieldError(errorNode, "Enter at least one domain.");
        domainsInput.focus();
        return;
      }
      if (!certInput.value.trim()) {
        setFieldError(errorNode, "Paste the certificate PEM.");
        certInput.focus();
        return;
      }
      if (!keyInput.value.trim()) {
        setFieldError(errorNode, "Paste the private key PEM.");
        keyInput.focus();
        return;
      }
      setPending(submit, true, "Uploading…", "Upload certificate");
      try {
        await api("/api/certificates/upload", {
          method: "POST",
          body: { domains: domains, cert_pem: certInput.value, key_pem: keyInput.value },
        });
        domainsInput.value = "";
        certInput.value = "";
        keyInput.value = "";
        toast("Certificate uploaded.", "ok");
        if (typeof requestRefresh === "function") requestRefresh();
      } catch (err) {
        if (err.status !== 401) setFieldError(errorNode, err.message || "Upload failed.");
      } finally {
        setPending(submit, false, "Uploading…", "Upload certificate");
      }
    });

    panel.appendChild(el("div", { class: "panel-body" }, form));
    return panel;
  }

  function acmeCertPanel(requestRefresh) {
    const panel = el("section", { class: "panel", "aria-labelledby": "acme-title" });
    panel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Automated" }),
          el("h2", { id: "acme-title", text: "Request Let's Encrypt certificate" })
        )
      )
    );

    const domainsInput = el("textarea", {
      id: "acme-domains",
      rows: "2",
      required: true,
      spellcheck: false,
      placeholder: "example.com, www.example.com",
    });
    const feedback = el("div", { class: "alert", role: "status", hidden: true });
    const submit = el("button", { type: "submit", class: "btn btn-primary", text: "Request certificate" });

    const form = el(
      "form",
      { class: "form-body", novalidate: true },
      field("Domains", domainsInput, "HTTP-01 validation requires a reachable HTTP listener on port 80."),
      el("p", { class: "hint", text: "Automated issuance is available when ACME is configured on the server. Custom upload works now." }),
      feedback,
      el("div", { class: "form-actions" }, submit)
    );

    function showAcmeFeedback(message, tone) {
      feedback.className = `alert alert-${tone}`;
      feedback.textContent = t(message);
      feedback.hidden = false;
    }

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      feedback.hidden = true;
      feedback.textContent = "";
      const domains = parseList(domainsInput.value);
      if (!domains.length) {
        showAcmeFeedback("Enter at least one domain.", "error");
        domainsInput.focus();
        return;
      }
      setPending(submit, true, "Requesting…", "Request certificate");
      try {
        await api("/api/certificates/acme", {
          method: "POST",
          body: { domains: domains },
        });
        showAcmeFeedback("Certificate request accepted. Issuance is pending.", "ok");
        toast("Let's Encrypt request accepted.", "ok");
        if (typeof requestRefresh === "function") requestRefresh();
      } catch (err) {
        if (err.status === 401) return;
        if (err.status === 501) {
          showAcmeFeedback(
            tf(
              "Automatic issuance is not available ({error}). Upload a custom certificate in the meantime.",
              { error: err.message }
            ),
            "info"
          );
        } else {
          showAcmeFeedback(err.message || "Certificate request failed.", "error");
        }
      } finally {
        setPending(submit, false, "Requesting…", "Request certificate");
      }
    });

    panel.appendChild(el("div", { class: "panel-body" }, form));
    return panel;
  }

  async function renderCertificates(mount, seq) {
    mount.appendChild(
      pageHeader("TLS", "SSL Certificates", "Upload custom PEM certificates or request automated issuance.")
    );

    const alertSlot = el("div", { class: "view-alert", role: "alert", hidden: true });
    const listBody = el("div", { class: "panel-body-flush" });
    const listPanel = el("section", { class: "panel", "aria-labelledby": "certs-title" });
    listPanel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Store" }),
          el("h2", { id: "certs-title", text: "Installed certificates" })
        ),
        el("button", { type: "button", class: "btn btn-small", text: "Refresh", onclick: () => navigate("certificates") })
      )
    );
    listPanel.appendChild(alertSlot);
    listPanel.appendChild(listBody);

    let refreshCertList = null;

    const body = el("div", { class: "view-body" });
    body.appendChild(listPanel);
    const forms = el(
      "div",
      { class: "split-grid" },
      uploadCertPanel(() => {
        if (refreshCertList) refreshCertList();
      }),
      acmeCertPanel(() => {
        if (refreshCertList) refreshCertList();
      })
    );
    body.appendChild(forms);
    mount.appendChild(body);

    async function load(initial) {
      if (initial) {
        clear(listBody);
        listBody.appendChild(loadingBlock("Loading certificates…"));
      }
      let certs;
      try {
        certs = await api("/api/certificates");
      } catch (err) {
        if (seq !== state.renderSeq || err.status === 401) return;
        clear(listBody);
        listBody.appendChild(errorBlock(err.message || "Failed to load certificates.", () => navigate("certificates")));
        return;
      }
      if (seq !== state.renderSeq) return;
      const list = Array.isArray(certs) ? certs : [];
      state.certs = list;
      clear(listBody);
      if (!list.length) {
        listBody.appendChild(
          el(
            "div",
            { class: "empty-state" },
            el("span", { class: "empty-mark", "aria-hidden": "true", text: "TLS" }),
            el("p", { text: "No certificates installed." }),
            el("p", { class: "muted", text: "Upload a PEM certificate and key to enable HTTPS for proxy hosts." })
          )
        );
        return;
      }
      listBody.appendChild(
        certTable(list, async (cert) => {
          const domains = Array.isArray(cert.domains) ? cert.domains.join(", ") : cert.id;
          const confirmed = await confirmDialog({
            title: "Delete certificate",
            message: tf(
              "Remove the certificate for {domains}? Hosts referencing it must be updated first.",
              { domains: domains }
            ),
            confirmLabel: "Delete certificate",
          });
          if (!confirmed) return;
          try {
            await api(`/api/certificates/${encodeURIComponent(cert.id)}`, { method: "DELETE" });
            toast("Certificate deleted.", "ok");
            setAlert(alertSlot, "", "error");
            await load(false);
          } catch (err) {
            if (err.status === 401) return;
            setAlert(alertSlot, err.message || "Failed to delete certificate.", "error");
          }
        })
      );
    }

    refreshCertList = () => {
      setAlert(alertSlot, "", "error");
      return load(false);
    };

    await load(true);
  }

  /* ---------- Logs ---------- */

  function logActionTone(action) {
    if (action === "block") return "danger";
    if (action === "challenge") return "warn";
    if (action === "honeypot") return "honeypot";
    if (action === "monitor") return "info";
    return "ok";
  }

  function formatLogTime(unixSeconds) {
    if (typeof unixSeconds !== "number" || !Number.isFinite(unixSeconds)) return "—";
    const iso = new Date(unixSeconds * 1000).toISOString();
    return `${iso.slice(5, 10)} ${iso.slice(11, 19)}`;
  }

  async function renderLogs(mount, seq) {
    const alertSlot = el("div", { class: "view-alert", role: "alert", hidden: true });
    const statsGrid = el("div", { class: "stat-grid" });
    const actionSelect = el(
      "select",
      { id: "log-action-filter", "aria-label": t("Action") },
      el("option", { value: "", text: "All actions" }),
      el("option", { value: "allow", text: "allow" }),
      el("option", { value: "block", text: "block" }),
      el("option", { value: "challenge", text: "challenge" }),
      el("option", { value: "honeypot", text: "honeypot" }),
      el("option", { value: "monitor", text: "monitor" })
    );
    const searchInput = el("input", {
      id: "log-search-filter",
      type: "search",
      class: "log-filter-input",
      placeholder: t("Filter by IP, host, path, rule, request ID…"),
      spellcheck: false,
      autocomplete: "off",
    });
    const ipInput = el("input", {
      id: "log-ip-filter",
      type: "text",
      class: "log-filter-input",
      placeholder: t("Client IP"),
      spellcheck: false,
      autocomplete: "off",
    });
    const hostInput = el("input", {
      id: "log-host-filter",
      type: "text",
      class: "log-filter-input",
      placeholder: t("Host"),
      spellcheck: false,
      autocomplete: "off",
    });
    const reasonInput = el("input", {
      id: "log-reason-filter",
      type: "text",
      class: "log-filter-input",
      placeholder: t("Reason (e.g. waf)"),
      spellcheck: false,
      autocomplete: "off",
    });
    const statusInput = el("input", {
      id: "log-status-filter",
      type: "number",
      min: "100",
      max: "599",
      step: "1",
      class: "log-filter-input",
      placeholder: t("Status"),
      autocomplete: "off",
    });
    const exportCsvLink = el("a", {
      id: "log-export-csv",
      class: "btn btn-small",
      href: "/api/logs/export?format=csv",
      download: "rwaf-logs.csv",
      text: "Export CSV",
    });
    const exportJsonLink = el("a", {
      id: "log-export-json",
      class: "btn btn-small",
      href: "/api/logs/export?format=json",
      download: "rwaf-logs.json",
      text: "Export JSON",
    });
    const autoCheckbox = el("input", { id: "log-auto-refresh", type: "checkbox" });
    autoCheckbox.checked = true;
    const autoLabel = el(
      "label",
      { for: "log-auto-refresh", class: "log-auto-refresh" },
      autoCheckbox,
      el("span", { text: "Auto-refresh" })
    );
    const refreshBtn = el("button", { type: "button", class: "btn btn-small", text: "Refresh" });
    const clearBtn = el("button", {
      type: "button",
      class: "btn btn-small btn-danger-ghost",
      text: "Clear logs",
    });

    const toolbar = el(
      "div",
      { class: "log-toolbar" },
      actionSelect,
      searchInput,
      ipInput,
      hostInput,
      reasonInput,
      statusInput,
      exportCsvLink,
      exportJsonLink,
      autoLabel,
      refreshBtn,
      clearBtn
    );
    const analyticsSlot = el("div", { class: "log-analytics" });
    const listBody = el("div", { class: "panel-body-flush" });
    const footerSlot = el("div", { class: "log-footer", hidden: true });
    const loadOlderBtn = el("button", {
      type: "button",
      class: "btn btn-small",
      text: "Load older",
    });
    footerSlot.appendChild(loadOlderBtn);

    const panel = el("section", { class: "panel", "aria-labelledby": "logs-title" });
    panel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Telemetry" }),
          el("h2", { id: "logs-title", text: "Traffic & security logs" })
        )
      )
    );
    panel.appendChild(alertSlot);
    panel.appendChild(toolbar);
    panel.appendChild(analyticsSlot);
    panel.appendChild(listBody);
    panel.appendChild(footerSlot);

    mount.appendChild(
      pageHeader(
        "Telemetry",
        "Logs",
        "Live WAF events, blocks, challenges and access logs."
      )
    );
    const body = el("div", { class: "view-body" }, statsGrid, panel);
    mount.appendChild(body);

    let entries = [];
    let debounceTimer = null;
    let pollTimer = null;
    let lastPageCount = 0;

    function filterParams() {
      const qs = new URLSearchParams();
      if (actionSelect.value) qs.set("action", actionSelect.value);
      const q = searchInput.value.trim();
      if (q) qs.set("search", q);
      const ip = ipInput.value.trim();
      if (ip) qs.set("ip", ip);
      const host = hostInput.value.trim();
      if (host) qs.set("host", host);
      const reason = reasonInput.value.trim();
      if (reason) qs.set("reason", reason);
      const status = statusInput.value.trim();
      if (status) qs.set("status", status);
      return qs;
    }

    function buildQuery(beforeId) {
      const qs = filterParams();
      qs.set("limit", "100");
      if (beforeId != null) qs.set("before_id", String(beforeId));
      return `/api/logs?${qs.toString()}`;
    }

    function updateExportLinks() {
      const csv = filterParams();
      csv.set("format", "csv");
      exportCsvLink.href = `/api/logs/export?${csv.toString()}`;
      const json = filterParams();
      json.set("format", "json");
      exportJsonLink.href = `/api/logs/export?${json.toString()}`;
    }

    function renderStats(stats) {
      clear(statsGrid);
      const s = stats || {};
      statsGrid.append(
        statCard("Total requests", String(s.total_requests || 0), s.persisted_enabled ? "redb + memory" : "memory"),
        statCard("Blocked", String(s.blocked_requests || 0), "403 / 429 / 413", (s.blocked_requests || 0) > 0 ? "danger" : "ok"),
        statCard("Challenged", String(s.challenged_requests || 0), "JS PoW", (s.challenged_requests || 0) > 0 ? "warn" : "ok"),
        statCard("Honeypot", String(s.honeypot_requests || 0), "decoy", (s.honeypot_requests || 0) > 0 ? "warn" : "ok"),
        statCard("Monitored", String(s.monitored_requests || 0), "log only", "info")
      );
    }

    function analyticsList(title, items) {
      const list = el("ul", { class: "analytics-list" });
      const rows = Array.isArray(items) ? items : [];
      if (!rows.length) {
        list.appendChild(el("li", { class: "analytics-empty", text: "No data yet." }));
      } else {
        for (const item of rows) {
          list.appendChild(
            el(
              "li",
              null,
              el("span", {
                class: "analytics-name",
                text: String(item.name || "—"),
                title: String(item.name || "—"),
              }),
              el("span", { class: "analytics-count", text: String(item.count || 0) })
            )
          );
        }
      }
      return el(
        "div",
        { class: "analytics-card" },
        el("h3", { text: title }),
        list
      );
    }

    function renderAnalytics(analytics) {
      clear(analyticsSlot);
      if (!analytics) return;
      const buckets = Array.isArray(analytics.buckets) ? analytics.buckets : [];
      const maxTotal = buckets.reduce((max, bucket) => Math.max(max, bucket.total || 0), 0) || 1;
      const bars = buckets.map((bucket) => {
        const total = bucket.total || 0;
        const blocked = bucket.blocked || 0;
        const totalPct = Math.round((total / maxTotal) * 100);
        const blockedPct = Math.round((blocked / maxTotal) * 100);
        const label = `${formatLogTime(bucket.minute_start)} — total ${total}, blocked ${blocked}`;
        const bar = el("div", { class: "log-bar", title: label, "aria-label": label });
        if (totalPct > 0) {
          bar.appendChild(el("span", { class: "log-bar-total", style: `height:${totalPct}%` }));
        }
        if (blockedPct > 0) {
          bar.appendChild(el("span", { class: "log-bar-blocked", style: `height:${blockedPct}%` }));
        }
        return bar;
      });
      const firstBucket = buckets.length ? buckets[0].minute_start : null;
      const lastBucket = buckets.length ? buckets[buckets.length - 1].minute_start : null;
      analyticsSlot.appendChild(
        el(
          "div",
          { class: "analytics-card analytics-chart" },
          el(
            "div",
            { class: "log-chart-head" },
            el("h3", { text: "Traffic per minute (last 60 minutes)" }),
            el(
              "div",
              { class: "log-chart-legend", "aria-label": "Chart legend" },
              el("span", null, el("i", { class: "legend-total" }), "Total"),
              el("span", null, el("i", { class: "legend-blocked" }), "Blocked")
            )
          ),
          el("div", { class: "log-chart" }, bars),
          el(
            "div",
            { class: "log-chart-axis" },
            el("span", { text: firstBucket != null ? formatLogTime(firstBucket) : "—" }),
            el("span", { text: lastBucket != null ? formatLogTime(lastBucket) : "—" })
          )
        )
      );
      const grid = el(
        "div",
        { class: "analytics-grid" },
        analyticsList("Top attacker IPs", analytics.top_ips),
        analyticsList("Top triggered rules", analytics.top_rules),
        analyticsList("Top blocked paths", analytics.top_paths),
        analyticsList("Reason breakdown", analytics.by_reason)
      );
      analyticsSlot.appendChild(grid);
    }

    async function applyIpPolicy(ip, mode) {
      try {
        const current = await api("/api/settings");
        const targetKey = mode === "block" ? "blacklist_ips" : "allowlist_ips";
        const otherKey = mode === "block" ? "allowlist_ips" : "blacklist_ips";
        const target = Array.isArray(current[targetKey]) ? current[targetKey].slice() : [];
        if (!target.includes(ip)) target.push(ip);
        current[targetKey] = target;
        if (Array.isArray(current[otherKey])) {
          current[otherKey] = current[otherKey].filter((item) => item !== ip);
        }
        await api("/api/settings", { method: "PUT", body: current });
        toast(mode === "block" ? "IP added to blacklist." : "IP added to allowlist.", "ok");
      } catch (err) {
        if (err.status !== 401) toast(err.message || "Failed to update settings.", "error");
      }
    }

    async function excludePathPolicy(path) {
      if (!path || !path.startsWith("/")) return;
      try {
        const current = await api("/api/settings");
        const excluded =
          current.body_inspection && Array.isArray(current.body_inspection.excluded_paths)
            ? current.body_inspection.excluded_paths.slice()
            : [];
        if (!excluded.includes(path)) excluded.push(path);
        if (!current.body_inspection) current.body_inspection = {};
        current.body_inspection.excluded_paths = excluded;
        await api("/api/settings", { method: "PUT", body: current });
        toast("Path added to body inspection exclusions.", "ok");
      } catch (err) {
        if (err.status !== 401) toast(err.message || "Failed to update settings.", "error");
      }
    }

    function renderRows() {
      clear(listBody);
      if (!entries.length) {
        listBody.appendChild(
          el(
            "div",
            { class: "empty-state" },
            el("span", { class: "empty-mark", "aria-hidden": "true", text: "00" }),
            el("p", { text: "No log entries match the current filters." })
          )
        );
        footerSlot.hidden = true;
        return;
      }
      const table = el("table", { class: "data-table log-table" });
      table.appendChild(
        el(
          "thead",
          null,
          el(
            "tr",
            null,
            el("th", { scope: "col", text: "Time" }),
            el("th", { scope: "col", text: "Action" }),
            el("th", { scope: "col", text: "Status" }),
            el("th", { scope: "col", text: "Client IP" }),
            el("th", { scope: "col", text: "Host" }),
            el("th", { scope: "col", text: "Request" }),
            el("th", { scope: "col", text: "Reason / Rules" }),
            el("th", { scope: "col", text: "Latency" }),
            el("th", { scope: "col", class: "col-actions", text: "Actions" })
          )
        )
      );
      const tbody = el("tbody");
      for (const entry of entries) {
        const ipText = entry.country ? `${entry.client_ip} (${entry.country})` : String(entry.client_ip || "—");
        const rules = Array.isArray(entry.matched_rules) && entry.matched_rules.length
          ? `${entry.reason} · ${entry.matched_rules.join(", ")}`
          : String(entry.reason || "—");
        const reqText = `${entry.method || "GET"} ${entry.path || "/"}`;
        const reqIdFull = String(entry.request_id || "");
        const reqIdShort = reqIdFull.length > 8 ? reqIdFull.slice(0, 8) : reqIdFull;
        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", { class: "mono", text: formatLogTime(entry.timestamp_unix) }),
            el("td", null, badge(String(entry.action || "allow"), logActionTone(entry.action))),
            el("td", { class: "mono", text: String(entry.status || 0) }),
            el("td", { class: "mono", text: ipText }),
            el("td", { class: "mono", text: String(entry.host || "—") }),
            el(
              "td",
              { class: "mono cell-path", title: reqIdFull ? `${reqText} [${reqIdFull}]` : reqText },
              el("div", { text: reqText }),
              reqIdShort ? el("div", { class: "log-req-id", text: reqIdShort }) : null,
              entry.ja4h ? el("div", { class: "log-req-id", title: `JA4H: ${entry.ja4h}`, text: entry.ja4h }) : null
            ),
            el("td", { class: "mono cell-rules", text: entry.risk_score ? `${rules} (${entry.risk_score})` : rules }),
            el("td", { class: "mono", text: `${entry.latency_ms != null ? entry.latency_ms : 0} ms` }),
            el(
              "td",
              { class: "col-actions log-row-actions" },
              entry.client_ip && entry.client_ip !== "—"
                ? el("button", {
                    type: "button",
                    class: "btn btn-small btn-danger-ghost",
                    text: "Block IP",
                    onclick: () => applyIpPolicy(entry.client_ip, "block"),
                  })
                : null,
              entry.client_ip && entry.client_ip !== "—"
                ? el("button", {
                    type: "button",
                    class: "btn btn-small",
                    text: "Allow IP",
                    onclick: () => applyIpPolicy(entry.client_ip, "allow"),
                  })
                : null,
              entry.path && String(entry.path).startsWith("/")
                ? el("button", {
                    type: "button",
                    class: "btn btn-small",
                    text: "Exclude path",
                    onclick: () => excludePathPolicy(entry.path),
                  })
                : null
            )
          )
        );
      }
      table.appendChild(tbody);
      listBody.appendChild(el("div", { class: "table-wrap" }, table));
      footerSlot.hidden = lastPageCount < 100;
    }

    async function fetchLogs(opts) {
      const append = Boolean(opts && opts.append);
      const initial = Boolean(opts && opts.initial);
      if (initial) {
        clear(listBody);
        listBody.appendChild(loadingBlock("Loading logs…"));
      }
      const beforeId = append && entries.length ? entries[entries.length - 1].id : null;
      try {
        const data = await api(buildQuery(beforeId));
        if (seq !== state.renderSeq) return;
        const page = Array.isArray(data && data.entries) ? data.entries : [];
        lastPageCount = page.length;
        entries = append ? entries.concat(page) : page;
        renderStats(data && data.stats);
        renderAnalytics(data && data.analytics);
        renderRows();
        setAlert(alertSlot, "", "error");
      } catch (err) {
        if (seq !== state.renderSeq || err.status === 401) return;
        if (initial) {
          clear(listBody);
          listBody.appendChild(errorBlock(err.message || "Failed to load logs.", () => navigate("logs")));
        } else {
          setAlert(alertSlot, err.message || "Failed to load logs.", "error");
        }
      }
    }

    function schedulePoll() {
      if (pollTimer) {
        window.clearTimeout(pollTimer);
        pollTimer = null;
      }
      if (seq !== state.renderSeq || !autoCheckbox.checked || !mount.isConnected) return;
      pollTimer = window.setTimeout(async () => {
        if (seq !== state.renderSeq || !mount.isConnected) return;
        if (autoCheckbox.checked) await fetchLogs({ append: false });
        schedulePoll();
      }, 3000);
    }

    function scheduleFetch() {
      updateExportLinks();
      if (debounceTimer) window.clearTimeout(debounceTimer);
      debounceTimer = window.setTimeout(() => {
        void fetchLogs({ append: false });
      }, 250);
    }

    actionSelect.addEventListener("change", () => {
      updateExportLinks();
      void fetchLogs({ append: false });
    });
    for (const input of [searchInput, ipInput, hostInput, reasonInput, statusInput]) {
      input.addEventListener("input", scheduleFetch);
    }
    updateExportLinks();
    autoCheckbox.addEventListener("change", schedulePoll);
    refreshBtn.addEventListener("click", () => {
      void fetchLogs({ append: false });
    });
    loadOlderBtn.addEventListener("click", () => {
      void fetchLogs({ append: true });
    });
    clearBtn.addEventListener("click", async () => {
      const confirmed = await confirmDialog({
        title: "Clear logs",
        message: "Clear all stored traffic logs?",
        confirmLabel: "Clear logs",
      });
      if (!confirmed) return;
      try {
        await api("/api/logs", { method: "DELETE" });
        toast("Logs cleared.", "ok");
        entries = [];
        lastPageCount = 0;
        await fetchLogs({ append: false });
      } catch (err) {
        if (err.status === 401) return;
        setAlert(alertSlot, err.message || "Failed to clear logs.", "error");
      }
    });

    await fetchLogs({ initial: true });
    schedulePoll();
  }

  function parseWeightedUpstreamEntry(token) {
    const raw = String(token || "").trim();
    if (!raw) return { error: "" };
    let hostPort = raw;
    let weight = 1;
    const at = raw.lastIndexOf("@");
    if (at > 0) {
      const wRaw = raw.slice(at + 1).trim();
      weight = Number(wRaw);
      hostPort = raw.slice(0, at).trim();
    }
    if (!Number.isInteger(weight) || weight < 1 || weight > 1000) {
      return {
        error: tf("Weight for upstream '{line}' must be an integer between 1 and 1000.", {
          line: raw,
        }),
      };
    }
    const sep = hostPort.lastIndexOf(":");
    if (sep <= 0 || sep === hostPort.length - 1) {
      return {
        error: tf(
          "Additional upstream '{line}' must be in host:port format with port 1–65535 (optional @weight).",
          { line: raw }
        ),
      };
    }
    const host = hostPort.slice(0, sep).trim();
    const portRaw = hostPort.slice(sep + 1).trim();
    const port = Number(portRaw);
    if (!host || !/^\d+$/.test(portRaw) || !Number.isInteger(port) || port < 1 || port > 65535) {
      return {
        error: tf(
          "Additional upstream '{line}' must be in host:port format with port 1–65535 (optional @weight).",
          { line: raw }
        ),
      };
    }
    return { value: { host, port, weight } };
  }

  function formatWeightedUpstream(ep) {
    const weight = ep && ep.weight != null ? Number(ep.weight) : 1;
    return `${ep.host}:${ep.port}${Number.isInteger(weight) && weight !== 1 ? `@${weight}` : ""}`;
  }

  function hostUpdatePayload(host, overrides = {}) {
    const payload = {
      domains: host.domains,
      scheme: host.scheme || "http",
      upstream_host: host.upstream_host,
      upstream_port: host.upstream_port,
      upstream_weight: host.upstream_weight ?? 1,
      upstream_http2: host.upstream_http2 === true,
      extra_upstreams: Array.isArray(host.extra_upstreams)
        ? host.extra_upstreams.map((ep) => ({
            host: ep.host,
            port: ep.port,
            weight: ep.weight ?? 1,
          }))
        : [],
      connect_timeout_ms: host.connect_timeout_ms ?? null,
      read_timeout_ms: host.read_timeout_ms ?? null,
      write_timeout_ms: host.write_timeout_ms ?? null,
      health_check_interval_secs: host.health_check_interval_secs ?? null,
      health_check_http: host.health_check_http ?? null,
      certificate_id: host.certificate_id || null,
      waf_enabled: Boolean(host.waf_enabled),
      challenge_enabled: Boolean(host.challenge_enabled),
      waf_policy: host.waf_policy || null,
      enabled: host.enabled !== false,
      max_request_body_bytes: host.max_request_body_bytes ?? null,
      path_routes: Array.isArray(host.path_routes)
        ? host.path_routes.map((pr) => ({
            path_prefix: pr.path_prefix,
            scheme: pr.scheme || "http",
            upstream_host: pr.upstream_host,
            upstream_port: pr.upstream_port,
            upstream_weight: pr.upstream_weight ?? 1,
            upstream_http2: pr.upstream_http2 === true,
            extra_upstreams: Array.isArray(pr.extra_upstreams)
              ? pr.extra_upstreams.map((ep) => ({
                  host: ep.host,
                  port: ep.port,
                  weight: ep.weight ?? 1,
                }))
              : [],
            connect_timeout_ms: pr.connect_timeout_ms ?? null,
            read_timeout_ms: pr.read_timeout_ms ?? null,
            write_timeout_ms: pr.write_timeout_ms ?? null,
            upstream_tls: pr.upstream_tls
              ? {
                  sni: pr.upstream_tls.sni || null,
                  ca_pem: pr.upstream_tls.ca_pem || null,
                  client_cert_pem: pr.upstream_tls.client_cert_pem || null,
                  client_key_pem: null,
                  insecure_skip_verify: Boolean(pr.upstream_tls.insecure_skip_verify),
                }
              : null,
          }))
        : [],
      upstream_tls: host.upstream_tls
        ? {
            sni: host.upstream_tls.sni || null,
            ca_pem: host.upstream_tls.ca_pem || null,
            client_cert_pem: host.upstream_tls.client_cert_pem || null,
            client_key_pem: null,
            insecure_skip_verify: Boolean(host.upstream_tls.insecure_skip_verify),
          }
        : null,
    };
    return { ...payload, ...overrides };
  }

  function endpointHealthList(upstreams) {
    const list = Array.isArray(upstreams) ? upstreams : [];
    if (!list.length) return el("span", { class: "muted", text: "—" });
    return el(
      "div",
      { class: "endpoint-list" },
      ...list.map((ep) =>
        el(
          "span",
          { class: "endpoint-item" },
          el("span", { class: "mono", text: `${ep.host}:${ep.port}` }),
          ep.weight != null
            ? el("span", { class: "muted", text: `×${ep.weight}` })
            : null,
          ep.healthy === null || ep.healthy === undefined
            ? null
            : badge(ep.healthy ? "healthy" : "unhealthy", ep.healthy ? "ok" : "danger")
        )
      )
    );
  }

  async function saveSettingsPatch(patch) {
    const current = await api("/api/settings");
    const next = { ...current, ...patch };
    return api("/api/settings", { method: "PUT", body: next });
  }

  async function renderLoadBalancing(mount, seq) {
    mount.appendChild(
      pageHeader(
        "Traffic",
        "Load Balancing",
        "Inspect upstream pools and edit round-robin/failover targets and pool timeouts per host."
      )
    );
    const body = el("div", { class: "view-body" });
    mount.appendChild(body);
    body.appendChild(loadingBlock("Loading load balancing…"));

    let hosts;
    let status;
    try {
      const results = await Promise.all([api("/api/hosts"), api("/api/routing/status")]);
      hosts = results[0];
      status = results[1];
    } catch (err) {
      if (seq !== state.renderSeq || err.status === 401) return;
      clear(body);
      body.appendChild(errorBlock(err.message || "Failed to load load balancing.", () => navigate("load-balancing")));
      return;
    }
    if (seq !== state.renderSeq) return;
    const hostList = Array.isArray(hosts) ? hosts : [];
    const statusById = new Map(
      (status && Array.isArray(status.hosts) ? status.hosts : []).map((item) => [item.host_id, item])
    );
    clear(body);

    const alertSlot = el("div", { class: "view-alert", role: "alert", hidden: true });
    const panel = el("section", { class: "panel", "aria-labelledby": "lb-title" });
    panel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Traffic" }),
          el("h2", { id: "lb-title", text: "Upstream pools" })
        ),
        el("button", {
          type: "button",
          class: "btn btn-small",
          text: "Refresh",
          onclick: () => navigate("load-balancing"),
        })
      )
    );
    panel.appendChild(alertSlot);
    const listBody = el("div", { class: "panel-body-flush" });
    panel.appendChild(listBody);
    body.appendChild(panel);

    if (!hostList.length) {
      listBody.appendChild(
        el(
          "div",
          { class: "empty-state" },
          el("p", { text: "No proxy hosts configured." }),
          el("p", { class: "muted", text: "Add a proxy host first, then configure its upstream pool here." }),
          el("button", {
            type: "button",
            class: "btn btn-primary",
            text: "Add proxy host",
            onclick: () => openHostModal(null, () => navigate("load-balancing")),
          })
        )
      );
      return;
    }

    const table = el(
      "table",
      { class: "data-table" },
      el(
        "thead",
        null,
        el(
          "tr",
          null,
          el("th", { scope: "col", text: "Host" }),
          el("th", { scope: "col", text: "Pool" }),
          el("th", { scope: "col", text: "Algorithm" }),
          el("th", { scope: "col", text: "Upstreams / health" }),
          el("th", { scope: "col", class: "col-actions", text: "Actions" })
        )
      )
    );
    const tbody = el("tbody");
    for (const host of hostList) {
      const domains = Array.isArray(host.domains) ? host.domains.join(", ") : host.id;
      const statusHost = statusById.get(host.id);
      const defaultStatus = statusHost ? statusHost.default_pool : null;
      const defaultUpstreams =
        defaultStatus && Array.isArray(defaultStatus.upstreams)
          ? defaultStatus.upstreams
          : [
              { host: host.upstream_host, port: host.upstream_port, weight: host.upstream_weight ?? 1, healthy: null },
              ...(Array.isArray(host.extra_upstreams)
                ? host.extra_upstreams.map((ep) => ({ host: ep.host, port: ep.port, weight: ep.weight ?? 1, healthy: null }))
                : []),
            ];
      tbody.appendChild(
        el(
          "tr",
          null,
          el(
            "td",
            { class: "cell-domains" },
            el("span", { class: "mono", text: domains }),
            host.enabled === false ? badge("disabled", "warn") : null
          ),
          el("td", { text: "default" }),
          el("td", null, badge("weighted round-robin + failover", "info")),
          el("td", null, endpointHealthList(defaultUpstreams)),
          el(
            "td",
            { class: "col-actions" },
            el("button", {
              type: "button",
              class: "btn btn-small",
              text: "Edit pool",
              onclick: () => openLoadBalanceModal(host, () => navigate("load-balancing")),
            })
          )
        )
      );
      for (const pr of Array.isArray(host.path_routes) ? host.path_routes : []) {
        const statusRoute = statusHost
          ? (statusHost.path_routes || []).find((item) => item.path_prefix === pr.path_prefix)
          : null;
        const poolStatus = statusRoute ? statusRoute.pool : null;
        const routeUpstreams =
          poolStatus && Array.isArray(poolStatus.upstreams)
            ? poolStatus.upstreams
            : [
                { host: pr.upstream_host, port: pr.upstream_port, weight: pr.upstream_weight ?? 1, healthy: null },
                ...(Array.isArray(pr.extra_upstreams)
                  ? pr.extra_upstreams.map((ep) => ({ host: ep.host, port: ep.port, weight: ep.weight ?? 1, healthy: null }))
                  : []),
              ];
        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", { class: "muted", text: "↳ path route" }),
            el("td", { class: "mono", text: pr.path_prefix }),
            el("td", null, badge("weighted round-robin + failover", "info")),
            el("td", null, endpointHealthList(routeUpstreams)),
            el("td", { class: "col-actions" }, el("span", { class: "muted", text: "Edit in Proxy Hosts" }))
          )
        );
      }
    }
    table.appendChild(tbody);
    listBody.appendChild(el("div", { class: "table-wrap" }, table));
  }

  function openLoadBalanceModal(host, onSaved) {
    const extraInput = el("textarea", {
      id: "lb-extra-upstreams",
      rows: "3",
      spellcheck: false,
      class: "mono",
      placeholder: "127.0.0.1:8081\n127.0.0.1:8082",
    });
    if (Array.isArray(host.extra_upstreams)) {
      extraInput.value = host.extra_upstreams.map(formatWeightedUpstream).join("\n");
    }
    const primaryWeightInput = el("input", {
      id: "lb-primary-weight",
      type: "number",
      min: "1",
      max: "1000",
      step: "1",
      placeholder: "1",
    });
    primaryWeightInput.value = String(host.upstream_weight != null ? host.upstream_weight : 1);
    const lbHttp2Checkbox = el("input", { id: "lb-upstream-http2", type: "checkbox" });
    lbHttp2Checkbox.checked = host.upstream_http2 === true;
    const connectInput = el("input", {
      id: "lb-connect-timeout",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "5000",
    });
    if (host.connect_timeout_ms != null) connectInput.value = String(host.connect_timeout_ms);
    const readInput = el("input", {
      id: "lb-read-timeout",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "30000",
    });
    if (host.read_timeout_ms != null) readInput.value = String(host.read_timeout_ms);
    const writeInput = el("input", {
      id: "lb-write-timeout",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "30000",
    });
    if (host.write_timeout_ms != null) writeInput.value = String(host.write_timeout_ms);
    const errorNode = el("p", { class: "field-error", role: "alert", hidden: true });
    const form = el(
      "form",
      { class: "form-body", novalidate: true },
      el("p", {
        class: "hint",
        text: "Requests use smooth weighted round-robin over healthy upstreams with failover to the next untried endpoint.",
      }),
      el(
        "div",
        { class: "form-grid" },
        field(
          "Primary upstream",
          el("input", {
            type: "text",
            value: `${host.upstream_host}:${host.upstream_port}`,
            readOnly: true,
            class: "mono",
          })
        ),
        field("Primary weight", primaryWeightInput, "Integer 1–1000 (default 1).")
      ),
      checkboxField(
        "Upstream HTTP/2 (gRPC/h2c)",
        lbHttp2Checkbox,
        "Use HTTP/2 to the upstream pool (strict h2 for gRPC; TLS uses ALPN h2)."
      ),
      field(
        "Additional upstreams (host:port@weight)",
        extraInput,
        "One target per line: host:port or host:port@weight (weight 1–1000)."
      ),
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field("Connect timeout (ms)", connectInput, "Default 5000 ms."),
        field("Read timeout (ms)", readInput, "Default 30000 ms."),
        field("Write timeout (ms)", writeInput, "Default 30000 ms.")
      ),
      errorNode
    );
    let modal;
    const parseOptional = (input, label) => {
      const raw = input.value.trim();
      if (raw === "") return null;
      const num = Number(raw);
      if (!Number.isInteger(num) || num < 1) {
        setFieldError(errorNode, `${label} must be a positive integer or left empty.`);
        input.focus();
        throw new Error("invalid");
      }
      return num;
    };
    const submit = async (close) => {
      setFieldError(errorNode, "");
      try {
        const extraUpstreams = [];
        for (const line of String(extraInput.value || "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean)) {
          const parsed = parseWeightedUpstreamEntry(line);
          if (!parsed.value) throw new Error(parsed.error);
          extraUpstreams.push(parsed.value);
        }
        const primaryWeightRaw = primaryWeightInput.value.trim() || "1";
        const upstream_weight = Number(primaryWeightRaw);
        if (!Number.isInteger(upstream_weight) || upstream_weight < 1 || upstream_weight > 1000) {
          setFieldError(errorNode, "Primary weight must be an integer between 1 and 1000.");
          primaryWeightInput.focus();
          throw new Error("invalid");
        }
        const connect_timeout_ms = parseOptional(connectInput, "Connect timeout");
        const read_timeout_ms = parseOptional(readInput, "Read timeout");
        const write_timeout_ms = parseOptional(writeInput, "Write timeout");
        await api(`/api/hosts/${encodeURIComponent(host.id)}`, {
          method: "PUT",
          body: hostUpdatePayload(host, {
            upstream_weight,
            upstream_http2: lbHttp2Checkbox.checked,
            extra_upstreams: extraUpstreams,
            connect_timeout_ms,
            read_timeout_ms,
            write_timeout_ms,
          }),
        });
        toast("Load balancing settings saved.", "ok");
        close();
        onSaved();
      } catch (err) {
        if (err && err.message === "invalid") return;
        if (err.status === 401) return;
        setFieldError(errorNode, err.message || "Failed to save load balancing settings.");
      }
    };
    modal = openModal({
      title: "Edit upstream pool",
      bodyNode: form,
      footer: (close) => [
        el("button", { type: "button", class: "btn", text: "Cancel", onclick: close }),
        el("button", {
          type: "button",
          class: "btn btn-primary",
          text: "Save pool",
          onclick: () => void submit(close),
        }),
      ],
    });
    void modal;
  }

  async function renderHealthChecks(mount, seq) {
    mount.appendChild(
      pageHeader(
        "Traffic",
        "Health Checks",
        "View live upstream health and configure TCP/HTTP health probes per host."
      )
    );
    const body = el("div", { class: "view-body" });
    mount.appendChild(body);
    body.appendChild(loadingBlock("Loading health checks…"));

    let hosts;
    let status;
    try {
      const results = await Promise.all([api("/api/hosts"), api("/api/routing/status")]);
      hosts = results[0];
      status = results[1];
    } catch (err) {
      if (seq !== state.renderSeq || err.status === 401) return;
      clear(body);
      body.appendChild(errorBlock(err.message || "Failed to load health checks.", () => navigate("health-checks")));
      return;
    }
    if (seq !== state.renderSeq) return;
    const hostList = Array.isArray(hosts) ? hosts : [];
    const statusById = new Map(
      (status && Array.isArray(status.hosts) ? status.hosts : []).map((item) => [item.host_id, item])
    );
    clear(body);

    const panel = el("section", { class: "panel", "aria-labelledby": "hc-title" });
    panel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Traffic" }),
          el("h2", { id: "hc-title", text: "Health checks" })
        ),
        el("button", {
          type: "button",
          class: "btn btn-small",
          text: "Refresh",
          onclick: () => navigate("health-checks"),
        })
      )
    );
    const listBody = el("div", { class: "panel-body-flush" });
    panel.appendChild(listBody);
    body.appendChild(panel);

    if (!hostList.length) {
      listBody.appendChild(
        el("div", { class: "empty-state" }, el("p", { text: "No proxy hosts configured." }))
      );
      return;
    }
    const table = el(
      "table",
      { class: "data-table" },
      el(
        "thead",
        null,
        el(
          "tr",
          null,
          el("th", { scope: "col", text: "Host" }),
          el("th", { scope: "col", text: "Interval" }),
          el("th", { scope: "col", text: "Probe" }),
          el("th", { scope: "col", text: "Endpoint health" }),
          el("th", { scope: "col", class: "col-actions", text: "Actions" })
        )
      )
    );
    const tbody = el("tbody");
    for (const host of hostList) {
      const domains = Array.isArray(host.domains) ? host.domains.join(", ") : host.id;
      const statusHost = statusById.get(host.id);
      const defaultPool = statusHost ? statusHost.default_pool : null;
      const endpoints =
        defaultPool && Array.isArray(defaultPool.upstreams)
          ? defaultPool.upstreams
          : [
              { host: host.upstream_host, port: host.upstream_port, weight: host.upstream_weight ?? 1, healthy: null },
              ...(Array.isArray(host.extra_upstreams)
                ? host.extra_upstreams.map((ep) => ({ host: ep.host, port: ep.port, weight: ep.weight ?? 1, healthy: null }))
                : []),
            ];
      for (const pr of Array.isArray(host.path_routes) ? host.path_routes : []) {
        const routeStatus = statusHost
          ? (statusHost.path_routes || []).find((item) => item.path_prefix === pr.path_prefix)
          : null;
        if (routeStatus && routeStatus.pool && Array.isArray(routeStatus.pool.upstreams)) {
          for (const ep of routeStatus.pool.upstreams) {
            if (!endpoints.some((e) => e.host === ep.host && e.port === ep.port)) endpoints.push(ep);
          }
        }
      }
      const interval =
        host.health_check_interval_secs != null
          ? `${host.health_check_interval_secs}s`
          : statusHost && statusHost.health_check_interval_secs != null
            ? `${statusHost.health_check_interval_secs}s (auto)`
            : "off";
      const hc = host.health_check_http;
      const probe = hc
        ? `HTTP ${hc.path}${hc.expected_status ? ` → ${hc.expected_status}` : ""}${hc.host ? ` (Host ${hc.host})` : ""}`
        : "TCP connect";
      tbody.appendChild(
        el(
          "tr",
          null,
          el(
            "td",
            { class: "cell-domains" },
            el("span", { class: "mono", text: domains }),
            host.enabled === false ? badge("disabled", "warn") : null
          ),
          el("td", { class: "mono", text: interval }),
          el("td", { class: "mono", text: probe }),
          el("td", null, endpointHealthList(endpoints)),
          el(
            "td",
            { class: "col-actions" },
            el("button", {
              type: "button",
              class: "btn btn-small",
              text: "Edit checks",
              onclick: () => openHealthCheckModal(host, () => navigate("health-checks")),
            })
          )
        )
      );
    }
    table.appendChild(tbody);
    listBody.appendChild(el("div", { class: "table-wrap" }, table));
  }

  function openHealthCheckModal(host, onSaved) {
    const intervalInput = el("input", {
      id: "hc-interval",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "10",
    });
    if (host.health_check_interval_secs != null) intervalInput.value = String(host.health_check_interval_secs);
    const existing = host.health_check_http || null;
    const pathInput = el("input", { id: "hc-path", type: "text", spellcheck: false, placeholder: "/healthz" });
    if (existing && existing.path) pathInput.value = existing.path;
    const statusInput = el("input", {
      id: "hc-status",
      type: "number",
      min: "100",
      max: "599",
      step: "1",
      placeholder: "200-399",
    });
    if (existing && existing.expected_status != null) statusInput.value = String(existing.expected_status);
    const hostHeaderInput = el("input", {
      id: "hc-host",
      type: "text",
      spellcheck: false,
      placeholder: "Host header (optional)",
    });
    if (existing && existing.host) hostHeaderInput.value = existing.host;
    const errorNode = el("p", { class: "field-error", role: "alert", hidden: true });
    const form = el(
      "form",
      { class: "form-body", novalidate: true },
      el("p", {
        class: "hint",
        text: "Leave interval empty to disable active probing (multi-upstream hosts default to 10s). Leave HTTP path empty for TCP connect probes.",
      }),
      field("Health check interval (s)", intervalInput, "Positive integer seconds, or empty to disable."),
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field("HTTP health check path", pathInput, "HTTP GET path, e.g. /healthz."),
        field("Expected status", statusInput, "Optional single HTTP status code (100–599)."),
        field("Host header", hostHeaderInput, "Optional Host override for the probe.")
      ),
      errorNode
    );
    const submit = async (close) => {
      setFieldError(errorNode, "");
      let interval = null;
      if (intervalInput.value.trim() !== "") {
        interval = Number(intervalInput.value.trim());
        if (!Number.isInteger(interval) || interval < 1) {
          setFieldError(errorNode, "Health check interval must be a positive integer or left empty.");
          intervalInput.focus();
          return;
        }
      }
      let health_check_http = null;
      const path = pathInput.value.trim();
      if (path) {
        if (!path.startsWith("/") || /\s/.test(path)) {
          setFieldError(errorNode, "HTTP health check path must start with '/' and contain no spaces.");
          pathInput.focus();
          return;
        }
        let expected_status = null;
        if (statusInput.value.trim() !== "") {
          expected_status = Number(statusInput.value.trim());
          if (!Number.isInteger(expected_status) || expected_status < 100 || expected_status > 599) {
            setFieldError(errorNode, "Expected status must be between 100 and 599 or left empty.");
            statusInput.focus();
            return;
          }
        }
        const hostHeader = hostHeaderInput.value.trim();
        if (hostHeader && /\s/.test(hostHeader)) {
          setFieldError(errorNode, "Host header must not contain whitespace.");
          hostHeaderInput.focus();
          return;
        }
        health_check_http = { path, expected_status, host: hostHeader || null };
      }
      try {
        await api(`/api/hosts/${encodeURIComponent(host.id)}`, {
          method: "PUT",
          body: hostUpdatePayload(host, {
            health_check_interval_secs: interval,
            health_check_http,
          }),
        });
        toast("Health check settings saved.", "ok");
        close();
        onSaved();
      } catch (err) {
        if (err.status === 401) return;
        setFieldError(errorNode, err.message || "Failed to save health check settings.");
      }
    };
    openModal({
      title: "Edit health checks",
      bodyNode: form,
      footer: (close) => [
        el("button", { type: "button", class: "btn", text: "Cancel", onclick: close }),
        el("button", {
          type: "button",
          class: "btn btn-primary",
          text: "Save health checks",
          onclick: () => void submit(close),
        }),
      ],
    });
  }

  async function renderConnectionPooling(mount, seq) {
    mount.appendChild(
      pageHeader(
        "Traffic",
        "Connection Pooling",
        "Tune Pingora's built-in upstream connection reuse and TCP keepalive settings."
      )
    );
    const body = el("div", { class: "view-body" });
    mount.appendChild(body);
    body.appendChild(loadingBlock("Loading connection pool settings…"));
    let settings;
    try {
      settings = await api("/api/settings");
    } catch (err) {
      if (seq !== state.renderSeq || err.status === 401) return;
      clear(body);
      body.appendChild(errorBlock(err.message || "Failed to load connection pool settings.", () => navigate("pooling")));
      return;
    }
    if (seq !== state.renderSeq) return;
    clear(body);
    const pool = settings && settings.connection_pool ? settings.connection_pool : {};
    const idleInput = el("input", {
      id: "pool-idle",
      type: "number",
      min: "1",
      max: "86400",
      step: "1",
      placeholder: "Pingora default",
    });
    if (pool.idle_timeout_secs != null) idleInput.value = String(pool.idle_timeout_secs);
    const kaIdleInput = el("input", {
      id: "pool-ka-idle",
      type: "number",
      min: "1",
      max: "86400",
      step: "1",
      placeholder: "Disabled",
    });
    if (pool.tcp_keepalive_idle_secs != null) kaIdleInput.value = String(pool.tcp_keepalive_idle_secs);
    const kaIntervalInput = el("input", {
      id: "pool-ka-interval",
      type: "number",
      min: "1",
      max: "86400",
      step: "1",
      placeholder: "Same as idle",
    });
    if (pool.tcp_keepalive_interval_secs != null) kaIntervalInput.value = String(pool.tcp_keepalive_interval_secs);
    const kaCountInput = el("input", {
      id: "pool-ka-count",
      type: "number",
      min: "1",
      max: "100",
      step: "1",
      placeholder: "3",
    });
    if (pool.tcp_keepalive_count != null) kaCountInput.value = String(pool.tcp_keepalive_count);
    const errorNode = el("p", { class: "field-error", role: "alert", hidden: true });
    const saveBtn = el("button", { type: "submit", class: "btn btn-primary", text: "Save pool settings" });
    const form = el(
      "form",
      { class: "panel settings-form", novalidate: true },
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Traffic" }),
          el("h2", { text: "Upstream connection pool" })
        )
      ),
      el(
        "div",
        { class: "form-body" },
        el("p", {
          class: "hint",
          text: "Pingora automatically pools and reuses upstream HTTP connections. Empty fields keep Pingora defaults; these values apply globally to upstream peers.",
        }),
        field(
          "Pool idle timeout (s)",
          idleInput,
          "Seconds an idle upstream connection stays in the reuse pool before closing (empty = Pingora default)."
        ),
        el(
          "div",
          { class: "form-grid form-grid-3" },
          field(
            "TCP keepalive idle (s)",
            kaIdleInput,
            "Enable TCP keepalive after this idle time (empty disables keepalive)."
          ),
          field(
            "TCP keepalive interval (s)",
            kaIntervalInput,
            "Seconds between keepalive probes (defaults to idle time)."
          ),
          field("TCP keepalive count", kaCountInput, "Probes before closing (default 3).")
        ),
        errorNode,
        el("div", { class: "form-actions" }, saveBtn)
      )
    );
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      setFieldError(errorNode, "");
      const parseOpt = (input, label, max) => {
        if (input.value.trim() === "") return null;
        const num = Number(input.value.trim());
        if (!Number.isInteger(num) || num < 1 || num > max) {
          setFieldError(
            errorNode,
            tf("{label} must be an integer between 1 and {max}, or empty.", {
              label: t(label),
              max: max,
            })
          );
          input.focus();
          return undefined;
        }
        return num;
      };
      const idle_timeout_secs = parseOpt(idleInput, "Pool idle timeout", 86400);
      if (idle_timeout_secs === undefined) return;
      const tcp_keepalive_idle_secs = parseOpt(kaIdleInput, "TCP keepalive idle", 86400);
      if (tcp_keepalive_idle_secs === undefined) return;
      const tcp_keepalive_interval_secs = parseOpt(kaIntervalInput, "TCP keepalive interval", 86400);
      if (tcp_keepalive_interval_secs === undefined) return;
      const tcp_keepalive_count = parseOpt(kaCountInput, "TCP keepalive count", 100);
      if (tcp_keepalive_count === undefined) return;
      if (tcp_keepalive_interval_secs != null && tcp_keepalive_idle_secs == null) {
        setFieldError(errorNode, "TCP keepalive idle must be set when interval is configured.");
        kaIdleInput.focus();
        return;
      }
      setPending(saveBtn, true, "Saving…", "Save pool settings");
      try {
        await saveSettingsPatch({
          connection_pool: {
            idle_timeout_secs,
            tcp_keepalive_idle_secs,
            tcp_keepalive_interval_secs,
            tcp_keepalive_count,
          },
        });
        toast("Connection pool settings saved.", "ok");
      } catch (err) {
        if (err.status !== 401) setFieldError(errorNode, err.message || "Failed to save connection pool settings.");
      } finally {
        setPending(saveBtn, false, "Saving…", "Save pool settings");
      }
    });
    body.appendChild(form);
  }

  async function renderRateLimiting(mount, seq) {
    mount.appendChild(
      pageHeader(
        "Traffic",
        "Rate Limiting",
        "Configure fast per-client-IP and per-path rate limits. IP allowlist/blocklist stays in Settings."
      )
    );
    const body = el("div", { class: "view-body" });
    mount.appendChild(body);
    body.appendChild(loadingBlock("Loading rate limiting settings…"));
    let settings;
    try {
      settings = await api("/api/settings");
    } catch (err) {
      if (seq !== state.renderSeq || err.status === 401) return;
      clear(body);
      body.appendChild(errorBlock(err.message || "Failed to load rate limiting settings.", () => navigate("rate-limit")));
      return;
    }
    if (seq !== state.renderSeq) return;
    clear(body);
    const rate = settings && settings.rate_limit ? settings.rate_limit : {};
    const ipRpsInput = el("input", { id: "rl-ip-rps", type: "number", min: "1", step: "1", required: true });
    ipRpsInput.value = String(rate.requests_per_second != null ? rate.requests_per_second : 100);
    const ipBurstInput = el("input", { id: "rl-ip-burst", type: "number", min: "1", step: "1", placeholder: "Automatic" });
    if (rate.burst_size != null) ipBurstInput.value = String(rate.burst_size);
    const uriRpsInput = el("input", { id: "rl-uri-rps", type: "number", min: "1", step: "1", placeholder: "Disabled" });
    if (rate.uri_requests_per_second != null) uriRpsInput.value = String(rate.uri_requests_per_second);
    const uriBurstInput = el("input", { id: "rl-uri-burst", type: "number", min: "1", step: "1", placeholder: "Automatic" });
    if (rate.uri_burst_size != null) uriBurstInput.value = String(rate.uri_burst_size);
    const scopedEntries = [];
    const scopedList = el("div", { class: "path-routes-editor" });
    const scopedEmpty = el("p", { class: "muted", text: "No scoped rate-limit rules configured." });
    function syncScopedEmpty() {
      if (scopedEntries.length && scopedEmpty.parentNode) scopedEmpty.remove();
      if (!scopedEntries.length && !scopedEmpty.parentNode) scopedList.appendChild(scopedEmpty);
    }
    function addScopedRow(rule) {
      const idInput = el("input", { type: "text", spellcheck: false, placeholder: "api-limit" });
      idInput.value = rule && rule.id ? rule.id : "";
      const nameInput = el("input", { type: "text", placeholder: "API Limit" });
      nameInput.value = rule && rule.name ? rule.name : "";
      const enabledBox = el("input", { type: "checkbox" });
      enabledBox.checked = rule ? rule.enabled !== false : true;
      const hostInput = el("input", { type: "text", spellcheck: false, placeholder: "*.example.com" });
      hostInput.value = rule && rule.host ? rule.host : "";
      const pathInput = el("input", { type: "text", spellcheck: false, class: "mono", placeholder: "/api/" });
      pathInput.value = rule && rule.path_prefix ? rule.path_prefix : "";
      const methodsInput = el("input", { type: "text", spellcheck: false, placeholder: "POST, PUT" });
      methodsInput.value = rule && Array.isArray(rule.methods) ? rule.methods.join(", ") : "";
      const rpsInput = el("input", { type: "number", min: "1", step: "1", placeholder: "10" });
      rpsInput.value = String(rule && rule.requests_per_second != null ? rule.requests_per_second : 10);
      const burstInput = el("input", { type: "number", min: "1", step: "1", placeholder: "Automatic" });
      if (rule && rule.burst_size != null) burstInput.value = String(rule.burst_size);
      const actionSelect = el(
        "select",
        null,
        el("option", { value: "block429", text: "Return 429" }),
        el("option", { value: "challenge", text: "Serve challenge" }),
        el("option", { value: "ban", text: "Temporarily ban" })
      );
      actionSelect.value =
        rule && ["block429", "challenge", "ban"].includes(rule.action) ? rule.action : "block429";
      const banTtlInput = el("input", { type: "number", min: "1", step: "1", placeholder: "600" });
      if (rule && rule.ban_ttl_secs != null) banTtlInput.value = String(rule.ban_ttl_secs);
      const entry = {
        idInput,
        nameInput,
        enabledBox,
        hostInput,
        pathInput,
        methodsInput,
        rpsInput,
        burstInput,
        actionSelect,
        banTtlInput,
        row: null,
      };
      const rmBtn = el("button", {
        type: "button",
        class: "btn btn-small btn-danger-ghost",
        text: "Remove",
        onclick: () => {
          const idx = scopedEntries.indexOf(entry);
          if (idx >= 0) scopedEntries.splice(idx, 1);
          entry.row.remove();
          syncScopedEmpty();
        },
      });
      entry.row = el(
        "div",
        { class: "path-route-row" },
        el(
          "div",
          { class: "path-route-head" },
          checkboxField("Enabled", enabledBox),
          rmBtn
        ),
        el(
          "div",
          { class: "form-grid form-grid-3" },
          field("Rule ID", idInput),
          field("Rule name", nameInput),
          field("Action", actionSelect)
        ),
        el(
          "div",
          { class: "form-grid form-grid-3" },
          field("Host (optional, supports *.domain)", hostInput),
          field("Path prefix (optional)", pathInput),
          field("Methods (comma separated, empty = all)", methodsInput)
        ),
        el(
          "div",
          { class: "form-grid form-grid-3" },
          field("Requests per second", rpsInput),
          field("Burst size", burstInput),
          field("Ban TTL (s)", banTtlInput)
        )
      );
      scopedEntries.push(entry);
      scopedList.appendChild(entry.row);
      syncScopedEmpty();
    }
    if (Array.isArray(rate.rules)) {
      for (const rule of rate.rules) addScopedRow(rule);
    }
    syncScopedEmpty();

    const bfEntries = [];
    const bfList = el("div", { class: "path-routes-editor" });
    const bfEmpty = el("p", { class: "muted", text: "No brute-force rules configured." });
    function syncBfEmpty() {
      if (bfEntries.length && bfEmpty.parentNode) bfEmpty.remove();
      if (!bfEntries.length && !bfEmpty.parentNode) bfList.appendChild(bfEmpty);
    }
    function addBfRow(rule) {
      const idInput = el("input", { type: "text", spellcheck: false, placeholder: "login-bf" });
      idInput.value = rule && rule.id ? rule.id : "";
      const nameInput = el("input", { type: "text", placeholder: "Login protection" });
      nameInput.value = rule && rule.name ? rule.name : "";
      const enabledBox = el("input", { type: "checkbox" });
      enabledBox.checked = rule ? rule.enabled !== false : true;
      const hostInput = el("input", { type: "text", spellcheck: false, placeholder: "*.example.com" });
      hostInput.value = rule && rule.host ? rule.host : "";
      const pathInput = el("input", { type: "text", spellcheck: false, class: "mono", placeholder: "/login" });
      pathInput.value = rule && rule.path_prefix ? rule.path_prefix : "/login";
      const methodsInput = el("input", { type: "text", spellcheck: false, placeholder: "POST" });
      methodsInput.value =
        rule && Array.isArray(rule.methods) && rule.methods.length ? rule.methods.join(", ") : "POST";
      const statusInput = el("input", { type: "text", spellcheck: false, placeholder: "401, 403" });
      statusInput.value =
        rule && Array.isArray(rule.status_codes) && rule.status_codes.length
          ? rule.status_codes.join(", ")
          : "401, 403";
      const maxFailInput = el("input", { type: "number", min: "1", step: "1", placeholder: "5" });
      maxFailInput.value = String(rule && rule.max_failures != null ? rule.max_failures : 5);
      const windowInput = el("input", { type: "number", min: "1", step: "1", placeholder: "60" });
      windowInput.value = String(rule && rule.window_secs != null ? rule.window_secs : 60);
      const banInput = el("input", { type: "number", min: "1", step: "1", placeholder: "900" });
      banInput.value = String(rule && rule.ban_ttl_secs != null ? rule.ban_ttl_secs : 900);
      const entry = {
        idInput,
        nameInput,
        enabledBox,
        hostInput,
        pathInput,
        methodsInput,
        statusInput,
        maxFailInput,
        windowInput,
        banInput,
        row: null,
      };
      const rmBtn = el("button", {
        type: "button",
        class: "btn btn-small btn-danger-ghost",
        text: "Remove",
        onclick: () => {
          const idx = bfEntries.indexOf(entry);
          if (idx >= 0) bfEntries.splice(idx, 1);
          entry.row.remove();
          syncBfEmpty();
        },
      });
      entry.row = el(
        "div",
        { class: "path-route-row" },
        el("div", { class: "path-route-head" }, checkboxField("Enabled", enabledBox), rmBtn),
        el(
          "div",
          { class: "form-grid form-grid-3" },
          field("Rule ID", idInput),
          field("Rule name", nameInput),
          field("Host (optional, supports *.domain)", hostInput)
        ),
        el(
          "div",
          { class: "form-grid form-grid-3" },
          field("Path prefix (optional)", pathInput),
          field("Methods (comma separated, empty = all)", methodsInput),
          field("Status codes (comma separated)", statusInput)
        ),
        el(
          "div",
          { class: "form-grid form-grid-3" },
          field("Max failures", maxFailInput),
          field("Window (s)", windowInput),
          field("Ban TTL (s)", banInput)
        )
      );
      bfEntries.push(entry);
      bfList.appendChild(entry.row);
      syncBfEmpty();
    }
    if (Array.isArray(rate.brute_force)) {
      for (const rule of rate.brute_force) addBfRow(rule);
    }
    syncBfEmpty();

    const errorNode = el("p", { class: "field-error", role: "alert", hidden: true });
    const saveBtn = el("button", { type: "submit", class: "btn btn-primary", text: "Save rate limits" });
    const form = el(
      "form",
      { class: "panel settings-form", novalidate: true },
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Traffic" }),
          el("h2", { text: "Rate limiting" })
        )
      ),
      el(
        "div",
        { class: "form-body" },
        el("p", {
          class: "hint",
          text: "GCRA rate limiting runs before WAF/upstream using fixed memory. Allowlisted IPs bypass all limits.",
        }),
        el("h4", { class: "sub-title", text: "Per client IP" }),
        el(
          "div",
          { class: "form-grid" },
          field("Requests per second", ipRpsInput, "Sustained limit for one client IP."),
          field("Burst size", ipBurstInput, "Allowed short burst; empty = same as RPS.")
        ),
        el("h4", { class: "sub-title", text: "Per path / per URI" }),
        el(
          "div",
          { class: "form-grid" },
          field("Requests per second", uriRpsInput, "Limit keyed by client IP + host + path; empty disables."),
          field("Burst size", uriBurstInput, "Burst for per-URI limit; empty = same as per-URI RPS.")
        ),
        el(
          "div",
          { class: "section-head" },
          el("h4", { class: "sub-title", text: "Scoped rate-limit rules" }),
          el("button", {
            type: "button",
            class: "btn btn-small",
            text: "Add scoped rule",
            onclick: () => addScopedRow(null),
          })
        ),
        scopedList,
        el(
          "div",
          { class: "section-head" },
          el("h4", { class: "sub-title", text: "Login brute-force protection" }),
          el("button", {
            type: "button",
            class: "btn btn-small",
            text: "Add brute-force rule",
            onclick: () => addBfRow(null),
          })
        ),
        bfList,
        errorNode,
        el("div", { class: "form-actions" }, saveBtn)
      )
    );
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      setFieldError(errorNode, "");
      const rps = Number(ipRpsInput.value.trim());
      if (!ipRpsInput.value.trim() || !Number.isInteger(rps) || rps < 1) {
        setFieldError(errorNode, "Requests per second must be a positive integer.");
        ipRpsInput.focus();
        return;
      }
      let burst = null;
      if (ipBurstInput.value.trim() !== "") {
        burst = Number(ipBurstInput.value.trim());
        if (!Number.isInteger(burst) || burst < 1) {
          setFieldError(errorNode, "Burst size must be a positive integer or left empty.");
          ipBurstInput.focus();
          return;
        }
      }
      let uriRps = null;
      if (uriRpsInput.value.trim() !== "") {
        uriRps = Number(uriRpsInput.value.trim());
        if (!Number.isInteger(uriRps) || uriRps < 1) {
          setFieldError(errorNode, "Per-URI requests per second must be a positive integer or left empty.");
          uriRpsInput.focus();
          return;
        }
      }
      let uriBurst = null;
      if (uriBurstInput.value.trim() !== "") {
        uriBurst = Number(uriBurstInput.value.trim());
        if (!Number.isInteger(uriBurst) || uriBurst < 1) {
          setFieldError(errorNode, "Per-URI burst size must be a positive integer or left empty.");
          uriBurstInput.focus();
          return;
        }
        if (uriRps === null) {
          setFieldError(errorNode, "Per-URI burst size requires per-URI requests per second.");
          uriRpsInput.focus();
          return;
        }
      }
      const scopedRules = [];
      for (const e of scopedEntries) {
        const id = e.idInput.value.trim();
        if (!id || /\s/.test(id)) {
          setFieldError(errorNode, "Scoped rule ID is required.");
          e.idInput.focus();
          return;
        }
        const srRps = Number(e.rpsInput.value.trim());
        if (!Number.isInteger(srRps) || srRps < 1) {
          setFieldError(errorNode, "Scoped rule RPS must be a positive integer.");
          e.rpsInput.focus();
          return;
        }
        const srBurstRaw = e.burstInput.value.trim();
        const srBurst = srBurstRaw === "" ? null : Number(srBurstRaw);
        const srBanRaw = e.banTtlInput.value.trim();
        const srBan = srBanRaw === "" ? null : Number(srBanRaw);
        scopedRules.push({
          id,
          name: e.nameInput.value.trim(),
          enabled: e.enabledBox.checked,
          host: e.hostInput.value.trim() || null,
          path_prefix: e.pathInput.value.trim() || null,
          methods: parseList(e.methodsInput.value).map((m) => m.toUpperCase()),
          requests_per_second: srRps,
          burst_size: srBurst,
          action: e.actionSelect.value || "block429",
          ban_ttl_secs: srBan,
        });
      }
      const bfRules = [];
      for (const e of bfEntries) {
        const id = e.idInput.value.trim();
        const pathPrefix = e.pathInput.value.trim();
        if (!id || /\s/.test(id) || !pathPrefix.startsWith("/")) {
          setFieldError(
            errorNode,
            "Brute-force rule ID and path prefix starting with '/' are required."
          );
          e.idInput.focus();
          return;
        }
        const maxFailures = Number(e.maxFailInput.value.trim());
        const windowSecs = Number(e.windowInput.value.trim());
        const banTtlSecs = Number(e.banInput.value.trim());
        if (
          !Number.isInteger(maxFailures) ||
          maxFailures < 1 ||
          !Number.isInteger(windowSecs) ||
          windowSecs < 1 ||
          !Number.isInteger(banTtlSecs) ||
          banTtlSecs < 1
        ) {
          setFieldError(
            errorNode,
            "Brute-force max failures, window, and ban TTL must be positive integers."
          );
          e.maxFailInput.focus();
          return;
        }
        const statusCodes = parseList(e.statusInput.value)
          .map((s) => Number(s))
          .filter((n) => Number.isInteger(n) && n >= 100 && n <= 599);
        bfRules.push({
          id,
          name: e.nameInput.value.trim(),
          enabled: e.enabledBox.checked,
          host: e.hostInput.value.trim() || null,
          path_prefix: pathPrefix,
          methods: parseList(e.methodsInput.value).map((m) => m.toUpperCase()),
          status_codes: statusCodes.length ? statusCodes : [401, 403],
          max_failures: maxFailures,
          window_secs: windowSecs,
          ban_ttl_secs: banTtlSecs,
        });
      }
      setPending(saveBtn, true, "Saving…", "Save rate limits");
      try {
        await saveSettingsPatch({
          rate_limit: {
            requests_per_second: rps,
            burst_size: burst,
            uri_requests_per_second: uriRps,
            uri_burst_size: uriBurst,
            rules: scopedRules,
            brute_force: bfRules,
          },
        });
        toast("Rate limit settings saved.", "ok");
      } catch (err) {
        if (err.status !== 401) setFieldError(errorNode, err.message || "Failed to save rate limits.");
      } finally {
        setPending(saveBtn, false, "Saving…", "Save rate limits");
      }
    });
    body.appendChild(form);
  }

  async function renderHoneypot(mount, seq) {
    mount.appendChild(
      pageHeader(
        "Traffic",
        "Honeypot",
        "Route suspicious or WAF-blocked traffic to an external decoy or the built-in honeypot server."
      )
    );
    const body = el("div", { class: "view-body" });
    mount.appendChild(body);
    body.appendChild(loadingBlock("Loading honeypot…"));

    let settings;
    let serverStatus;
    try {
      const results = await Promise.all([api("/api/settings"), api("/api/honeypot/status")]);
      settings = results[0];
      serverStatus = results[1];
    } catch (err) {
      if (seq !== state.renderSeq || err.status === 401) return;
      clear(body);
      body.appendChild(
        errorBlock(err.message || "Failed to load honeypot settings.", () => navigate("honeypot"))
      );
      return;
    }
    if (seq !== state.renderSeq) return;
    clear(body);

    const hpCfg = settings && settings.honeypot ? settings.honeypot : {};
    const embeddedCfg =
      hpCfg.embedded_server && typeof hpCfg.embedded_server === "object"
        ? hpCfg.embedded_server
        : {};

    const statusBadgeSlot = el("span");
    const statusListen = el("span", { class: "mono" });
    const statusHits = el("span", { class: "mono" });
    const statusLastHit = el("span", { class: "mono" });
    const statusError = el("p", { class: "field-error", role: "alert", hidden: true });

    function renderStatus(status) {
      const s = status && typeof status === "object" ? status : {};
      clear(statusBadgeSlot);
      if (s.running) statusBadgeSlot.appendChild(badge("running", "ok"));
      else if (s.error) statusBadgeSlot.appendChild(badge("error", "danger"));
      else statusBadgeSlot.appendChild(badge("stopped", "neutral"));
      statusListen.textContent = s.listen || embeddedCfg.listen || "-";
      statusHits.textContent = s.hits != null ? String(s.hits) : "0";
      statusLastHit.textContent = s.last_hit_unix
        ? new Date(s.last_hit_unix * 1000).toLocaleString()
        : t("Never");
      if (s.error) {
        statusError.textContent = s.error;
        statusError.hidden = false;
      } else {
        statusError.textContent = "";
        statusError.hidden = true;
      }
    }
    renderStatus(serverStatus);

    async function refreshStatus() {
      try {
        const status = await api("/api/honeypot/status");
        if (seq !== state.renderSeq) return null;
        serverStatus = status;
        renderStatus(status);
        return status;
      } catch (err) {
        if (err.status !== 401) {
          statusError.textContent = err.message || t("Failed to load honeypot status.");
          statusError.hidden = false;
        }
        return null;
      }
    }

    async function refreshStatusAfterSave(expectedRunning) {
      for (let attempt = 0; attempt < 20; attempt += 1) {
        const status = await api("/api/honeypot/status");
        if (seq !== state.renderSeq) return status;
        serverStatus = status;
        renderStatus(status);
        if (status && status.error) return status;
        if (status && Boolean(status.running) === expectedRunning) return status;
        await new Promise((resolve) => setTimeout(resolve, 150));
      }
      return refreshStatus();
    }

    const statusPanel = el(
      "section",
      { class: "panel", "aria-labelledby": "hp-server-title" },
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Honeypot" }),
          el("h2", { id: "hp-server-title", text: "Built-in honeypot server" })
        ),
        el("button", {
          type: "button",
          class: "btn btn-small",
          text: "Refresh status",
          onclick: () => refreshStatus(),
        })
      ),
      el(
        "div",
        { class: "panel-body" },
        el(
          "div",
          { class: "form-grid" },
          field("Server status", statusBadgeSlot),
          field("Listen", statusListen),
          field("Hits", statusHits),
          field("Last hit", statusLastHit)
        ),
        statusError
      )
    );
    body.appendChild(statusPanel);

    const hpEnabledCheckbox = el("input", { id: "hp-enabled", type: "checkbox" });
    hpEnabledCheckbox.checked = Boolean(hpCfg.enabled);
    const hpSchemeSelect = el(
      "select",
      { id: "hp-scheme" },
      el("option", { value: "http", text: "http" }),
      el("option", { value: "https", text: "https" })
    );
    hpSchemeSelect.value = hpCfg.scheme === "https" ? "https" : "http";
    const hpHostInput = el("input", {
      id: "hp-host",
      type: "text",
      spellcheck: false,
      placeholder: "127.0.0.1",
    });
    hpHostInput.value = hpCfg.upstream_host || "";
    const hpPortInput = el("input", {
      id: "hp-port",
      type: "number",
      min: "1",
      max: "65535",
      step: "1",
      placeholder: "9999",
    });
    if (hpCfg.upstream_port) hpPortInput.value = String(hpCfg.upstream_port);
    const hpBlockedCheckbox = el("input", { id: "hp-blocked", type: "checkbox" });
    hpBlockedCheckbox.checked = hpCfg.route_blocked_waf !== false;
    const hpScoreInput = el("input", {
      id: "hp-score",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "Disabled",
    });
    if (hpCfg.score_threshold != null) hpScoreInput.value = String(hpCfg.score_threshold);
    const hpTrapPathsInput = el("textarea", {
      id: "hp-trap-paths",
      rows: "4",
      spellcheck: false,
      class: "mono",
      placeholder: "/.env\n/wp-login.php\n/.git/config",
    });
    hpTrapPathsInput.value = Array.isArray(hpCfg.trap_paths) ? hpCfg.trap_paths.join("\n") : "";
    const hpAutoBlacklistCheckbox = el("input", { id: "hp-auto-blacklist", type: "checkbox" });
    hpAutoBlacklistCheckbox.checked = Boolean(hpCfg.auto_blacklist);
    const hpBlacklistTtlInput = el("input", {
      id: "hp-blacklist-ttl",
      type: "number",
      min: "1",
      max: "2592000",
      step: "1",
      placeholder: "3600",
    });
    if (hpCfg.blacklist_ttl_secs != null) {
      hpBlacklistTtlInput.value = String(hpCfg.blacklist_ttl_secs);
    }

    const hpUseEmbeddedCheckbox = el("input", { id: "hp-use-embedded", type: "checkbox" });
    hpUseEmbeddedCheckbox.checked = Boolean(hpCfg.use_embedded);
    const hpEmbeddedEnabledCheckbox = el("input", {
      id: "hp-embedded-enabled",
      type: "checkbox",
    });
    hpEmbeddedEnabledCheckbox.checked = Boolean(embeddedCfg.enabled);
    const hpListenInput = el("input", {
      id: "hp-embedded-listen",
      type: "text",
      spellcheck: false,
      class: "mono",
      placeholder: "127.0.0.1:9999",
    });
    hpListenInput.value = embeddedCfg.listen || "127.0.0.1:9999";

    const externalTargetWrap = el(
      "div",
      { class: "form-section", hidden: hpUseEmbeddedCheckbox.checked },
      el("h4", { class: "sub-title", text: "External decoy target" }),
      el(
        "div",
        { class: "form-grid form-grid-upstream" },
        field("Honeypot scheme", hpSchemeSelect),
        field("Honeypot host", hpHostInput),
        field("Honeypot port", hpPortInput)
      )
    );
    hpUseEmbeddedCheckbox.addEventListener("change", () => {
      externalTargetWrap.hidden = hpUseEmbeddedCheckbox.checked;
    });

    const errorNode = el("p", { class: "field-error", role: "alert", hidden: true });
    const saveBtn = el("button", {
      type: "submit",
      class: "btn btn-primary",
      text: "Save honeypot settings",
    });
    const revertBtn = el("button", {
      type: "button",
      class: "btn",
      text: "Revert changes",
      onclick: () => navigate("honeypot"),
    });

    const form = el(
      "form",
      { class: "panel settings-form", novalidate: true },
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Traffic" }),
          el("h2", { text: "Honeypot routing" })
        )
      ),
      el(
        "div",
        { class: "form-body" },
        checkboxField(
          "Enable honeypot routing",
          hpEnabledCheckbox,
          "Silently route suspicious or WAF-blocked traffic to an isolated decoy server instead of returning 403."
        ),
        checkboxField(
          "Route blocked WAF hits to honeypot",
          hpBlockedCheckbox,
          "When enabled, WAF blocks are silently sent to the honeypot instead of returning 403."
        ),
        field(
          "Honeypot score threshold",
          hpScoreInput,
          "Optional WAF risk score that routes suspicious traffic to the honeypot before blocking."
        ),
        field(
          "Trap paths (one per line)",
          hpTrapPathsInput,
          "Paths that are immediately routed to the honeypot when requested (for example /.env or /.git/config)."
        ),
        checkboxField(
          "Automatically blacklist honeypot hits",
          hpAutoBlacklistCheckbox,
          "Adds the client IP to an in-memory ban list when it triggers the honeypot."
        ),
        field(
          "Blacklist TTL (seconds)",
          hpBlacklistTtlInput,
          "Leave empty for a permanent ban until restart (1–2592000 seconds when set)."
        ),
        el("h3", { class: "sub-title", text: "Honeypot target" }),
        checkboxField(
          "Use built-in decoy server as honeypot target",
          hpUseEmbeddedCheckbox,
          "Route honeypot traffic to the embedded decoy listener instead of an external server."
        ),
        externalTargetWrap,
        checkboxField(
          "Run built-in honeypot server",
          hpEmbeddedEnabledCheckbox,
          "Start/stop the built-in decoy listener. Changes apply live when settings are saved."
        ),
        field(
          "Listen address",
          hpListenInput,
          "Bind address IP:port. Prefer 127.0.0.1; use 0.0.0.0 only behind a firewall."
        ),
        errorNode,
        el("div", { class: "form-actions" }, revertBtn, saveBtn)
      )
    );

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      setFieldError(errorNode, "");
      const hpEnabled = hpEnabledCheckbox.checked;
      const hpUseEmbedded = hpUseEmbeddedCheckbox.checked;
      const hpEmbeddedEnabled = hpEmbeddedEnabledCheckbox.checked;
      const listenRaw = hpListenInput.value.trim();
      const host = hpHostInput.value.trim();
      const portRaw = hpPortInput.value.trim();
      const port = portRaw ? Number(portRaw) : 0;

      const lastColon = listenRaw.lastIndexOf(":");
      const listenPort = Number(listenRaw.slice(lastColon + 1));
      if (
        !listenRaw ||
        lastColon <= 0 ||
        !Number.isInteger(listenPort) ||
        listenPort < 1 ||
        listenPort > 65535
      ) {
        setFieldError(
          errorNode,
          "Listen address must be in IP:port format (e.g. 127.0.0.1:9999)."
        );
        hpListenInput.focus();
        return;
      }
      if (hpEnabled && !hpUseEmbedded) {
        if (!host) {
          setFieldError(errorNode, "Honeypot host is required when honeypot routing is enabled.");
          hpHostInput.focus();
          return;
        }
        if (!portRaw || !Number.isInteger(port) || port < 1 || port > 65535) {
          setFieldError(errorNode, "Honeypot port must be an integer between 1 and 65535.");
          hpPortInput.focus();
          return;
        }
      }
      if (hpUseEmbedded && hpEnabled && !hpEmbeddedEnabled) {
        setFieldError(
          errorNode,
          "Built-in decoy target requires the built-in honeypot server to be enabled."
        );
        hpEmbeddedEnabledCheckbox.focus();
        return;
      }
      let hpScore = null;
      if (hpScoreInput.value.trim() !== "") {
        hpScore = Number(hpScoreInput.value.trim());
        if (!Number.isInteger(hpScore) || hpScore < 1) {
          setFieldError(
            errorNode,
            "Honeypot score threshold must be a positive integer or left empty."
          );
          hpScoreInput.focus();
          return;
        }
      }
      const splitLines = (value) =>
        value
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean);
      const hpTrapPaths = splitLines(hpTrapPathsInput.value);
      if (hpTrapPaths.length > 64) {
        setFieldError(errorNode, "Honeypot trap paths must be at most 64 entries.");
        hpTrapPathsInput.focus();
        return;
      }
      for (const trapPath of hpTrapPaths) {
        if (!trapPath.startsWith("/") || trapPath.length > 256 || /[\s?#]/.test(trapPath)) {
          setFieldError(
            errorNode,
            tf(
              "Honeypot trap path '{line}' must start with '/' and contain no whitespace, query, or fragment.",
              { line: trapPath }
            )
          );
          hpTrapPathsInput.focus();
          return;
        }
      }
      let hpBlacklistTtl = null;
      if (hpBlacklistTtlInput.value.trim() !== "") {
        hpBlacklistTtl = Number(hpBlacklistTtlInput.value.trim());
        if (!Number.isInteger(hpBlacklistTtl) || hpBlacklistTtl < 1 || hpBlacklistTtl > 2592000) {
          setFieldError(
            errorNode,
            "Honeypot blacklist TTL must be an integer between 1 and 2592000 seconds or left empty."
          );
          hpBlacklistTtlInput.focus();
          return;
        }
      }

      const honeypot = {
        enabled: hpEnabled,
        scheme: hpSchemeSelect.value === "https" ? "https" : "http",
        upstream_host: host,
        upstream_port: port,
        score_threshold: hpScore,
        route_blocked_waf: hpBlockedCheckbox.checked,
        trap_paths: hpTrapPaths,
        auto_blacklist: hpAutoBlacklistCheckbox.checked,
        blacklist_ttl_secs: hpBlacklistTtl,
        use_embedded: hpUseEmbedded,
        embedded_server: {
          enabled: hpEmbeddedEnabled,
          listen: listenRaw,
        },
      };

      setPending(saveBtn, true, "Saving…", "Save honeypot settings");
      try {
        await saveSettingsPatch({ honeypot });
        toast("Honeypot settings saved.", "ok");
        await refreshStatusAfterSave(hpEmbeddedEnabled);
      } catch (err) {
        if (err.status !== 401) {
          setFieldError(errorNode, err.message || "Failed to save honeypot settings.");
        }
      } finally {
        setPending(saveBtn, false, "Saving…", "Save honeypot settings");
      }
    });

    body.appendChild(form);
  }

  /* ---------- Settings ---------- */

  function buildSettingsForm(settings, acme, feedStatuses) {
    const rate = settings && settings.rate_limit ? settings.rate_limit : {};
    const form = el("form", { class: "panel settings-form", novalidate: true });
    form.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Policy" }),
          el("h2", { text: "WAF and traffic settings" })
        )
      )
    );

    const body = el("div", { class: "form-body" });
    form.appendChild(body);

    const rpsInput = el("input", { id: "set-rps", type: "number", min: "1", step: "1", required: true });
    rpsInput.value = String(rate.requests_per_second != null ? rate.requests_per_second : 100);
    const burstInput = el("input", {
      id: "set-burst",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "Automatic",
    });
    if (rate.burst_size != null) burstInput.value = String(rate.burst_size);
    const thresholdInput = el("input", { id: "set-threshold", type: "number", min: "1", step: "1", required: true });
    thresholdInput.value = String(settings && settings.threshold != null ? settings.threshold : 5);
    const paranoiaLevelInput = el("input", {
      id: "set-paranoia-level",
      type: "number",
      min: "1",
      max: "4",
      step: "1",
      required: true,
    });
    paranoiaLevelInput.value = String(
      settings && settings.paranoia_level != null ? settings.paranoia_level : 1
    );
    const modeSelect = el(
      "select",
      { id: "set-mode" },
      el("option", { value: "block", text: "Block" }),
      el("option", { value: "monitor", text: "Monitor (log only)" })
    );
    modeSelect.value = settings && settings.mode === "monitor" ? "monitor" : "block";
    const maxBodyInput = el("input", {
      id: "set-max-body",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "Unlimited",
    });
    if (settings && settings.max_request_body_bytes != null) {
      maxBodyInput.value = String(settings.max_request_body_bytes);
    }
    const bodyInspectInput = el("input", {
      id: "set-body-inspect",
      type: "number",
      min: "1",
      max: "10485760",
      step: "1",
      placeholder: "Disabled",
    });
    if (settings && settings.body_inspection_limit_bytes != null) {
      bodyInspectInput.value = String(settings.body_inspection_limit_bytes);
    }
    const uriRpsInput = el("input", {
      id: "set-uri-rps",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "Disabled",
    });
    if (rate.uri_requests_per_second != null) {
      uriRpsInput.value = String(rate.uri_requests_per_second);
    }
    const uriBurstInput = el("input", {
      id: "set-uri-burst",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "Automatic",
    });
    if (rate.uri_burst_size != null) {
      uriBurstInput.value = String(rate.uri_burst_size);
    }
    const blacklistInput = el("textarea", {
      id: "set-blacklist",
      rows: "4",
      spellcheck: false,
      class: "mono",
      placeholder: "203.0.113.10\n198.51.100.0/24",
    });
    blacklistInput.value = Array.isArray(settings && settings.blacklist_ips)
      ? settings.blacklist_ips.join("\n")
      : "";
    const allowlistInput = el("textarea", {
      id: "set-allowlist",
      rows: "4",
      spellcheck: false,
      class: "mono",
      placeholder: "10.0.0.0/8\n192.168.1.5",
    });
    allowlistInput.value = Array.isArray(settings && settings.allowlist_ips)
      ? settings.allowlist_ips.join("\n")
      : "";
    const trustedProxiesInput = el("textarea", {
      id: "set-trusted-proxies",
      rows: "4",
      spellcheck: false,
      class: "mono",
      placeholder: "127.0.0.1\n10.0.0.0/8",
    });
    trustedProxiesInput.value = Array.isArray(settings && settings.trusted_proxies)
      ? settings.trusted_proxies.join("\n")
      : "";

    const trafficSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-traffic-title" },
      el("h3", { id: "set-traffic-title", text: "Traffic controls" }),
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field(
          "Anomaly threshold",
          thresholdInput,
          "Requests reaching or exceeding this score are blocked."
        ),
        field(
          "Paranoia level",
          paranoiaLevelInput,
          "Higher levels enable stricter imported CRS rules (1–4)."
        ),
        field(
          "WAF mode",
          modeSelect,
          "Enforce WAF rule blocks (403) or log detections without blocking. Rate limits, IP blacklist and size limits stay active."
        ),
        field(
          "Max request body (bytes)",
          maxBodyInput,
          "Optional (default 10485760 = 10 MiB). Leave empty for unlimited."
        ),
        field(
          "Body inspection limit (bytes)",
          bodyInspectInput,
          "Inspect up to N bytes of JSON/form/text request bodies (default 65536 = 64 KiB, max 10 MiB). Leave empty to disable."
        )
      ),
      field(
        "Blacklisted IPs / CIDRs",
        blacklistInput,
        "One IP address or CIDR range per line (e.g. 203.0.113.10 or 198.51.100.0/24)."
      ),
      el(
        "div",
        { class: "form-grid" },
        field(
          "Allowlisted IPs / CIDRs",
          allowlistInput,
          "Trusted IPs or CIDRs that bypass blacklist, rate limiting and WAF rules."
        ),
        field(
          "Trusted proxies (CIDRs)",
          trustedProxiesInput,
          "Upstream proxy/LB IPs or CIDRs trusted for X-Forwarded-For / X-Real-IP headers."
        )
      )
    );
    body.appendChild(trafficSection);

    const feedEntries = [];
    const feedStatusById = new Map();
    for (const status of Array.isArray(feedStatuses) ? feedStatuses : []) {
      if (status && status.id) feedStatusById.set(status.id, status);
    }
    const savedFeedIds = new Set(
      (Array.isArray(settings && settings.ip_feeds) ? settings.ip_feeds : [])
        .map((feed) => feed && feed.id)
        .filter(Boolean)
    );
    const feedList = el("div", { class: "feed-list" });
    const feedEmpty = el("p", { class: "muted", text: "No IP feeds configured." });

    function makeFeedId() {
      return `feed-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
    }

    function formatFeedTime(unix) {
      if (!unix) return "—";
      const locale = state.lang === "tr" ? "tr-TR" : state.lang === "de" ? "de-DE" : "en-US";
      return new Date(unix * 1000).toLocaleString(locale);
    }

    function renderFeedStatus(node, status) {
      if (!status) {
        node.textContent = t("No data yet.");
        node.className = "feed-status muted";
        node.title = "";
        return;
      }
      const parts = [tf("{count} entries", { count: status.entry_count || 0 })];
      if (!status.enabled) {
        parts.push(t("Disabled"));
      } else if (status.active) {
        parts.push(t("Active"));
      } else {
        parts.push(t("Not active yet"));
      }
      if (status.last_success_unix) {
        parts.push(`${t("Last success")}: ${formatFeedTime(status.last_success_unix)}`);
      }
      if (status.last_error) {
        parts.push(`${t("Last error")}: ${status.last_error}`);
      }
      node.textContent = parts.join(" · ");
      node.className = status.last_error ? "feed-status feed-status-error" : "feed-status";
      node.title = status.last_error || "";
    }

    function updateAllFeedStatuses() {
      for (const entry of feedEntries) {
        renderFeedStatus(entry.statusNode, feedStatusById.get(entry.id));
      }
    }

    function refreshFeedEmpty() {
      const hasAny = feedEntries.length > 0;
      if (hasAny && feedEmpty.parentNode) feedEmpty.remove();
      if (!hasAny && !feedEmpty.parentNode) feedList.appendChild(feedEmpty);
    }

    function addFeedRow(feed) {
      const data = feed || {};
      const entry = {
        id: typeof data.id === "string" && data.id ? data.id : makeFeedId(),
      };
      const nameInput = el("input", {
        type: "text",
        spellcheck: false,
        placeholder: "Spamhaus DROP",
        "aria-label": "Feed name",
      });
      nameInput.value = typeof data.name === "string" ? data.name : "";
      const urlInput = el("input", {
        type: "url",
        spellcheck: false,
        placeholder: "https://www.spamhaus.org/drop/drop.txt",
        "aria-label": "Feed URL",
      });
      urlInput.value = typeof data.url === "string" ? data.url : "";
      const formatSelect = el(
        "select",
        { "aria-label": "Format" },
        el("option", { value: "spamhaus_drop", text: "Spamhaus DROP" }),
        el("option", { value: "plain", text: "Plain IP/CIDR list" })
      );
      formatSelect.value = data.format === "plain" ? "plain" : "spamhaus_drop";
      const refreshInput = el("input", {
        type: "number",
        min: "1",
        max: "168",
        step: "1",
        placeholder: "6",
        "aria-label": "Refresh (hours)",
      });
      refreshInput.value = String(data.refresh_hours != null ? data.refresh_hours : 6);
      const enabledCheckbox = el("input", { type: "checkbox" });
      enabledCheckbox.checked = data.enabled !== false;
      const statusNode = el("div", { class: "feed-status muted" });
      const refreshBtn = el("button", {
        type: "button",
        class: "btn btn-small",
        text: "Refresh now",
      });
      const removeBtn = el("button", {
        type: "button",
        class: "btn btn-small btn-danger-ghost",
        text: "Remove",
      });
      const row = el(
        "div",
        { class: "feed-row" },
        el(
          "div",
          { class: "feed-row-grid" },
          field("Name", nameInput),
          field("Feed URL", urlInput),
          field("Format", formatSelect),
          field("Refresh (hours)", refreshInput)
        ),
        el(
          "div",
          { class: "feed-row-meta" },
          checkboxField("Enabled", enabledCheckbox),
          el("div", { class: "feed-row-actions" }, refreshBtn, removeBtn)
        ),
        statusNode
      );
      Object.assign(entry, {
        row,
        nameInput,
        urlInput,
        formatSelect,
        refreshInput,
        enabledCheckbox,
        statusNode,
        refreshBtn,
      });
      refreshBtn.addEventListener("click", async () => {
        if (!savedFeedIds.has(entry.id)) {
          toast("Save settings before refreshing this feed.", "error");
          return;
        }
        setPending(refreshBtn, true, "Refreshing…", "Refresh now");
        try {
          const result = await api("/api/ip-feeds/refresh", {
            method: "POST",
            body: { id: entry.id },
          });
          const statuses = result && Array.isArray(result.feeds) ? result.feeds : [];
          feedStatusById.clear();
          for (const status of statuses) {
            if (status && status.id) feedStatusById.set(status.id, status);
          }
          updateAllFeedStatuses();
          toast("IP feed refresh completed.", "ok");
        } catch (err) {
          if (err.status !== 401) toast(err.message || "Failed to refresh IP feed.", "error");
        } finally {
          setPending(refreshBtn, false, "Refreshing…", "Refresh now");
        }
      });
      removeBtn.addEventListener("click", () => {
        const idx = feedEntries.indexOf(entry);
        if (idx >= 0) feedEntries.splice(idx, 1);
        row.remove();
        refreshFeedEmpty();
      });
      feedEntries.push(entry);
      feedList.appendChild(row);
      refreshFeedEmpty();
      renderFeedStatus(statusNode, feedStatusById.get(entry.id));
    }

    const addFeedBtn = el("button", {
      type: "button",
      class: "btn btn-small",
      text: "Add IP feed",
    });
    addFeedBtn.addEventListener("click", () => {
      addFeedRow({
        id: makeFeedId(),
        name: "",
        url: "",
        format: "spamhaus_drop",
        enabled: true,
        refresh_hours: 6,
      });
    });
    const ipFeedsSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-feeds-title" },
      el(
        "div",
        { class: "section-head" },
        el("h3", { id: "set-feeds-title", text: "IP feeds" }),
        addFeedBtn
      ),
      el("p", {
        class: "hint",
        text: "Periodic IP/CIDR blocklists fetched in the background. The allowlist always overrides feed entries.",
      }),
      feedList
    );
    for (const feed of Array.isArray(settings && settings.ip_feeds) ? settings.ip_feeds : []) {
      addFeedRow(feed);
    }
    refreshFeedEmpty();
    body.appendChild(ipFeedsSection);

    const secHdr = settings && settings.security_headers ? settings.security_headers : {};
    const secEnabledCheckbox = el("input", { id: "set-sec-enabled", type: "checkbox" });
    secEnabledCheckbox.checked = secHdr.enabled !== false;
    const secStripCheckbox = el("input", { id: "set-sec-strip", type: "checkbox" });
    secStripCheckbox.checked = secHdr.strip_server_headers !== false;
    const secNosniffCheckbox = el("input", { id: "set-sec-nosniff", type: "checkbox" });
    secNosniffCheckbox.checked = secHdr.x_content_type_options_nosniff !== false;
    const secXfoInput = el("input", {
      id: "set-sec-xfo",
      type: "text",
      spellcheck: false,
      placeholder: "SAMEORIGIN",
    });
    secXfoInput.value =
      secHdr.x_frame_options !== undefined ? (secHdr.x_frame_options || "") : "SAMEORIGIN";
    const secReferrerInput = el("input", {
      id: "set-sec-referrer",
      type: "text",
      spellcheck: false,
      placeholder: "strict-origin-when-cross-origin",
    });
    secReferrerInput.value =
      secHdr.referrer_policy !== undefined
        ? (secHdr.referrer_policy || "")
        : "strict-origin-when-cross-origin";
    const secHstsInput = el("input", {
      id: "set-sec-hsts",
      type: "text",
      spellcheck: false,
      placeholder: "max-age=31536000; includeSubDomains",
    });
    secHstsInput.value =
      secHdr.hsts !== undefined ? (secHdr.hsts || "") : "max-age=31536000; includeSubDomains";
    const secCspInput = el("input", {
      id: "set-sec-csp",
      type: "text",
      spellcheck: false,
      placeholder: "default-src 'self'",
    });
    secCspInput.value = secHdr.content_security_policy || "";

    const securityHeadersSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-sec-headers-title" },
      el("h3", { id: "set-sec-headers-title", text: "Response security headers" }),
      checkboxField(
        "Enable security headers",
        secEnabledCheckbox,
        "Strip leaky server headers (Server, X-Powered-By, etc.) and inject security headers on proxied responses."
      ),
      el(
        "div",
        { class: "form-grid" },
        checkboxField(
          "Strip Server / X-Powered-By headers",
          secStripCheckbox,
          "Remove Server, X-Powered-By, X-AspNet-Version, and X-AspNetMvc-Version from upstream responses."
        ),
        checkboxField(
          "Send X-Content-Type-Options: nosniff",
          secNosniffCheckbox,
          "Prevent MIME-type sniffing by browsers."
        )
      ),
      el(
        "div",
        { class: "form-grid" },
        field("X-Frame-Options", secXfoInput, "e.g. SAMEORIGIN or DENY. Leave empty to omit."),
        field(
          "Referrer-Policy",
          secReferrerInput,
          "e.g. strict-origin-when-cross-origin. Leave empty to omit."
        )
      ),
      el(
        "div",
        { class: "form-grid" },
        field(
          "Strict-Transport-Security (HSTS)",
          secHstsInput,
          "Sent on HTTPS responses only. Leave empty to omit."
        ),
        field(
          "Content-Security-Policy",
          secCspInput,
          "Optional CSP header value. Leave empty to omit."
        )
      )
    );
    body.appendChild(securityHeadersSection);

    const geoCfg = settings && settings.geoip ? settings.geoip : {};
    const geoBlockedInput = el("textarea", {
      id: "set-geo-blocked",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "KP, IR",
    });
    geoBlockedInput.value = Array.isArray(geoCfg.blocked_countries)
      ? geoCfg.blocked_countries.join(", ")
      : "";
    const geoAllowedInput = el("textarea", {
      id: "set-geo-allowed",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "TR, DE",
    });
    geoAllowedInput.value = Array.isArray(geoCfg.allowed_countries)
      ? geoCfg.allowed_countries.join(", ")
      : "";
    const geoChallengeInput = el("textarea", {
      id: "set-geo-challenge",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "US, CN",
    });
    geoChallengeInput.value = Array.isArray(geoCfg.challenge_countries)
      ? geoCfg.challenge_countries.join(", ")
      : "";

    const geoipReloadBtn = el("button", {
      type: "button",
      class: "btn btn-small",
      text: "Reload GeoIP database",
      onclick: async () => {
        setPending(geoipReloadBtn, true, "Loading…", "Reload GeoIP database");
        try {
          const res = await api("/api/geoip/reload", { method: "POST" });
          if (res && res.reloaded) {
            toast("GeoIP database reloaded.", "ok");
          } else {
            toast("No GeoIP database path configured.", "warn");
          }
        } catch (err) {
          if (err.status !== 401) {
            toast(err.message || "Failed to reload GeoIP database.", "error");
          }
        } finally {
          setPending(geoipReloadBtn, false, "Loading…", "Reload GeoIP database");
        }
      },
    });
    const geoipSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-geoip-title" },
      el(
        "div",
        { class: "section-head" },
        el("h3", { id: "set-geoip-title", text: "GeoIP country filtering" }),
        geoipReloadBtn
      ),
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field(
          "Blocked countries (ISO-2)",
          geoBlockedInput,
          "Comma or newline separated 2-letter country codes to block with 403 (requires geoip.db_path in config.json)."
        ),
        field(
          "Allowed countries (ISO-2)",
          geoAllowedInput,
          "If set, ONLY these 2-letter country codes are allowed."
        ),
        field(
          "Challenge countries (ISO-2)",
          geoChallengeInput,
          "Serve JS Proof-of-Work challenge to these countries when JS Challenge is enabled."
        )
      )
    );
    body.appendChild(geoipSection);

    const chalCfg = settings && settings.challenge ? settings.challenge : {};
    const chalEnabledCheckbox = el("input", { id: "set-chal-enabled", type: "checkbox" });
    chalEnabledCheckbox.checked = Boolean(chalCfg.enabled);
    const chalProviderSelect = el(
      "select",
      { id: "set-chal-provider" },
      el("option", { value: "pow", text: "Built-in Proof-of-Work" }),
      el("option", { value: "turnstile", text: "Cloudflare Turnstile" }),
      el("option", { value: "hcaptcha", text: "hCaptcha" })
    );
    chalProviderSelect.value = ["turnstile", "hcaptcha"].includes(chalCfg.provider)
      ? chalCfg.provider
      : "pow";
    const chalSiteKeyInput = el("input", {
      id: "set-chal-site-key",
      type: "text",
      spellcheck: false,
      autocomplete: "off",
    });
    if (chalCfg.site_key) chalSiteKeyInput.value = String(chalCfg.site_key);
    const hasSavedChallengeSecret = Boolean(chalCfg.has_secret_key);
    const chalSecretKeyInput = el("input", {
      id: "set-chal-secret-key",
      type: "password",
      spellcheck: false,
      autocomplete: "new-password",
      placeholder: hasSavedChallengeSecret
        ? t("Saved secret key is hidden. Enter a new value to replace it.")
        : "",
    });
    const chalClearSecretCheckbox = el("input", {
      id: "set-chal-clear-secret",
      type: "checkbox",
    });
    const chalClearSecretWrap = checkboxField(
      "Clear saved secret key",
      chalClearSecretCheckbox
    );
    chalClearSecretWrap.hidden = !hasSavedChallengeSecret;
    const chalDiffInput = el("input", {
      id: "set-chal-diff",
      type: "number",
      min: "8",
      max: "24",
      step: "1",
    });
    chalDiffInput.value = String(chalCfg.difficulty_bits != null ? chalCfg.difficulty_bits : 16);
    const chalTtlInput = el("input", {
      id: "set-chal-ttl",
      type: "number",
      min: "60",
      max: "86400",
      step: "1",
    });
    chalTtlInput.value = String(chalCfg.cookie_ttl_secs != null ? chalCfg.cookie_ttl_secs : 1800);
    const chalScoreInput = el("input", {
      id: "set-chal-score",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "Disabled",
    });
    if (chalCfg.score_threshold != null) {
      chalScoreInput.value = String(chalCfg.score_threshold);
    }
    const chalCaptchaWrap = el(
      "div",
      { class: "form-grid" },
      field("Site key", chalSiteKeyInput),
      field("Secret key", chalSecretKeyInput),
      chalClearSecretWrap
    );
    const chalDiffWrap = field(
      "Difficulty (leading zero bits)",
      chalDiffInput,
      "8–24 bits (default 16). Higher values slow down bots more."
    );
    function syncChalProvider() {
      const isPow = chalProviderSelect.value === "pow";
      chalCaptchaWrap.hidden = isPow;
      chalDiffWrap.hidden = !isPow;
    }
    chalProviderSelect.addEventListener("change", syncChalProvider);
    syncChalProvider();

    const challengeSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-challenge-title" },
      el("h3", { id: "set-challenge-title", text: "JS Challenge (Proof-of-Work)" }),
      checkboxField(
        "Enable stateless JS Challenge",
        chalEnabledCheckbox,
        "Require browsers to solve a lightweight SHA-256 Proof-of-Work challenge and receive an HMAC-signed cookie."
      ),
      field("Challenge provider", chalProviderSelect),
      chalCaptchaWrap,
      el(
        "div",
        { class: "form-grid form-grid-3" },
        chalDiffWrap,
        field(
          "Pass cookie TTL (seconds)",
          chalTtlInput,
          "60–86400 seconds (default 1800 = 30 min)."
        ),
        field(
          "Challenge score threshold",
          chalScoreInput,
          "Optional WAF score that triggers JS Challenge before blocking. Leave empty to disable score trigger."
        )
      )
    );
    body.appendChild(challengeSection);

    const ruleModeSelect = el(
      "select",
      { id: "set-rule-mode" },
      el("option", { value: "auto", text: "Auto (built-in protections + custom rules)" }),
      el("option", { value: "custom_only", text: "Custom list only (ignore built-in rules)" })
    );
    ruleModeSelect.value = settings && settings.rule_mode === "custom_only" ? "custom_only" : "auto";
    const globalCats = createCategoryCheckboxes(
      settings ? settings.disabled_builtin_categories : [],
      "set-cat"
    );

    const biCfg = settings && settings.body_inspection ? settings.body_inspection : {};
    const biModeSelect = el(
      "select",
      { id: "set-bi-mode" },
      el("option", { value: "auto", text: "Auto (scan form/JSON/text, skip uploads)" }),
      el("option", { value: "custom", text: "Custom list (selected content types only)" }),
      el("option", { value: "off", text: "Off (do not inspect request bodies)" })
    );
    biModeSelect.value = ["auto", "custom", "off"].includes(biCfg.mode) ? biCfg.mode : "auto";
    const biMultipartCheckbox = el("input", { id: "set-bi-multipart", type: "checkbox" });
    biMultipartCheckbox.checked = Boolean(biCfg.inspect_multipart);
    const biExcludedInput = el("textarea", {
      id: "set-bi-excluded",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "/upload\n/media",
    });
    biExcludedInput.value = Array.isArray(biCfg.excluded_paths) ? biCfg.excluded_paths.join("\n") : "";
    const biTypesInput = el("textarea", {
      id: "set-bi-types",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "application/json\ntext/",
    });
    biTypesInput.value = Array.isArray(biCfg.content_types) ? biCfg.content_types.join("\n") : "";
    const biExcludedField = field(
      "Excluded paths (one prefix per line)",
      biExcludedInput,
      "Paths starting with these prefixes skip body inspection (e.g. /upload)."
    );
    const biTypesField = field(
      "Allowed content types (one per line)",
      biTypesInput,
      "Used only in Custom list mode (e.g. application/json, text/)."
    );
    const catsWrap = el(
      "div",
      { class: "field" },
      el("label", { text: "Built-in protection categories" }),
      globalCats.container
    );

    function syncGlobalWafModes() {
      catsWrap.hidden = ruleModeSelect.value === "custom_only";
      biExcludedField.hidden = biModeSelect.value === "off";
      biTypesField.hidden = biModeSelect.value !== "custom";
    }
    ruleModeSelect.addEventListener("change", syncGlobalWafModes);
    biModeSelect.addEventListener("change", syncGlobalWafModes);
    syncGlobalWafModes();

    const bodyModeSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-body-mode-title" },
      el("h3", { id: "set-body-mode-title", text: "Body inspection mode" }),
      field("Body inspection mode", biModeSelect),
      biExcludedField,
      biTypesField,
      checkboxField(
        "Inspect multipart/form-data fields & filenames (skips binary uploads)",
        biMultipartCheckbox,
        "Scans form field names, values, and filenames while skipping binary file payloads."
      )
    );
    body.appendChild(bodyModeSection);

    const reqHdrCfg = settings && settings.request_headers ? settings.request_headers : {};
    const rhEnabledCheckbox = el("input", { id: "set-rh-enabled", type: "checkbox" });
    rhEnabledCheckbox.checked = reqHdrCfg.enabled !== false;
    const rhSpoofCheckbox = el("input", { id: "set-rh-spoof", type: "checkbox" });
    rhSpoofCheckbox.checked = reqHdrCfg.strip_spoofing_headers !== false;
    const rhStripInput = el("textarea", {
      id: "set-rh-strip",
      rows: "3",
      spellcheck: false,
      class: "mono",
      placeholder: "X-Internal-Auth\nX-Debug-User",
    });
    rhStripInput.value = Array.isArray(reqHdrCfg.strip_headers)
      ? reqHdrCfg.strip_headers.join("\n")
      : "";
    const requestHeadersSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-req-headers-title" },
      el("h3", { id: "set-req-headers-title", text: "Request header cleanup" }),
      checkboxField(
        "Enable upstream request header cleanup",
        rhEnabledCheckbox,
        "Strip spoofable and internal headers before forwarding requests to upstreams."
      ),
      checkboxField(
        "Strip spoofing & proxy headers",
        rhSpoofCheckbox,
        "Removes X-Original-URL, X-Rewrite-URL, X-Forwarded-Prefix, Proxy, Via, and untrusted Forwarded / CF-Connecting-IP / True-Client-IP."
      ),
      field(
        "Extra headers to strip (one per line)",
        rhStripInput,
        "Custom internal headers to remove before reaching the backend (e.g. X-Internal-Auth)."
      )
    );
    body.appendChild(requestHeadersSection);

    const rpCfg = settings && settings.response_inspection ? settings.response_inspection : {};
    const rpEnabledCheckbox = el("input", { id: "set-rp-enabled", type: "checkbox" });
    rpEnabledCheckbox.checked = rpCfg.enabled !== false;
    const rpHideCheckbox = el("input", { id: "set-rp-hide", type: "checkbox" });
    rpHideCheckbox.checked = rpCfg.hide_upstream_errors !== false;
    const rpBodyCheckbox = el("input", { id: "set-rp-body", type: "checkbox" });
    rpBodyCheckbox.checked = rpCfg.inspect_body_leaks !== false;
    const rpModeSelect = el(
      "select",
      { id: "set-rp-mode" },
      el("option", { value: "mask", text: "Mask matches" }),
      el("option", { value: "monitor", text: "Monitor only (log)" })
    );
    rpModeSelect.value = rpCfg.mode === "monitor" ? "monitor" : "mask";
    const rpMaxInput = el("input", {
      id: "set-rp-max",
      type: "number",
      min: "1024",
      max: "5242880",
      step: "1",
      placeholder: "262144",
    });
    if (rpCfg.max_inspect_bytes != null) rpMaxInput.value = String(rpCfg.max_inspect_bytes);
    const DEFAULT_RESPONSE_TYPES = [
      "text/html",
      "application/json",
      "text/plain",
      "text/xml",
      "application/xml",
      "application/javascript",
      "text/javascript",
    ];
    const rpTypesInput = el("textarea", {
      id: "set-rp-types",
      rows: "3",
      spellcheck: false,
      class: "mono",
      placeholder: "text/html\napplication/json",
    });
    rpTypesInput.value = Array.isArray(rpCfg.content_types)
      ? rpCfg.content_types.join("\n")
      : DEFAULT_RESPONSE_TYPES.join("\n");
    const responseProtectionSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-response-title" },
      el("h3", { id: "set-response-title", text: "Response protection" }),
      checkboxField(
        "Enable response protection",
        rpEnabledCheckbox,
        "Hide upstream 5xx error pages and inspect response bodies for sensitive data leaks."
      ),
      checkboxField(
        "Hide upstream 5xx errors",
        rpHideCheckbox,
        "Show a sanitized rwaf error page instead of raw backend 5xx bodies."
      ),
      checkboxField(
        "Mask sensitive data in response bodies",
        rpBodyCheckbox,
        "Detect credit cards, API/private keys, stack traces and database errors; mask matches or only log them."
      ),
      el(
        "div",
        { class: "form-grid form-grid-upstream" },
        field("Response leak mode", rpModeSelect),
        field(
          "Response inspection limit (bytes)",
          rpMaxInput,
          "Inspect at most this many response body bytes (1024–5242880)."
        )
      ),
      field(
        "Inspected response content types (one per line)",
        rpTypesInput,
        "Response body inspection is skipped for compressed responses."
      )
    );
    const BUILTIN_LEAK_RULES = [
      { id: "resp-leak-card", label: "Credit card numbers (Luhn)" },
      { id: "resp-leak-api-key", label: "API keys & JWTs" },
      { id: "resp-leak-private-key", label: "Private keys (PEM)" },
      { id: "resp-leak-stack-trace", label: "Stack traces" },
      { id: "resp-leak-db-error", label: "Database errors" },
    ];
    const rpDisabledSet = new Set(
      Array.isArray(rpCfg.disabled_builtin_rules)
        ? rpCfg.disabled_builtin_rules.map((id) => String(id).toLowerCase())
        : []
    );
    const rpBuiltinBoxes = {};
    const rpBuiltinGrid = el("div", { class: "cat-grid" });
    for (const rule of BUILTIN_LEAK_RULES) {
      const box = el("input", { id: `set-rp-${rule.id}`, type: "checkbox" });
      box.checked = !rpDisabledSet.has(rule.id);
      rpBuiltinBoxes[rule.id] = box;
      rpBuiltinGrid.appendChild(checkboxField(rule.label, box));
    }
    const rpCustomInput = el("textarea", {
      id: "set-rp-custom-rules",
      rows: "3",
      spellcheck: false,
      class: "mono",
      placeholder: "leak-iban | IBAN | \\b[A-Z]{2}\\d{2}[A-Z0-9]{11,30}\\b",
    });
    rpCustomInput.value = Array.isArray(rpCfg.custom_rules)
      ? rpCfg.custom_rules.map((r) => `${r.id} | ${r.name} | ${r.pattern}`).join("\n")
      : "";
    responseProtectionSection.appendChild(
      el("div", { class: "field" }, el("label", { text: "Built-in response leak rules" }), rpBuiltinGrid)
    );
    responseProtectionSection.appendChild(
      field(
        "Custom leak patterns (id | name | regex, one per line)",
        rpCustomInput,
        "Each custom regex is masked in place (or logged in Monitor mode)."
      )
    );
    body.appendChild(responseProtectionSection);

    const compCfg = settings && settings.compression ? settings.compression : {};
    const compEnabledCheckbox = el("input", { id: "set-comp-enabled", type: "checkbox" });
    compEnabledCheckbox.checked = Boolean(compCfg.enabled);
    const compGzipCheckbox = el("input", { id: "set-comp-gzip", type: "checkbox" });
    compGzipCheckbox.checked = compCfg.gzip !== false;
    const compBrotliCheckbox = el("input", { id: "set-comp-brotli", type: "checkbox" });
    compBrotliCheckbox.checked = compCfg.brotli !== false;
    const compMinBytesInput = el("input", {
      id: "set-comp-min-bytes",
      type: "number",
      min: "0",
      step: "1",
      placeholder: "1024",
    });
    compMinBytesInput.value = String(compCfg.min_bytes != null ? compCfg.min_bytes : 1024);
    const DEFAULT_COMP_TYPES = [
      "text/",
      "application/json",
      "application/javascript",
      "text/javascript",
      "application/xml",
      "text/xml",
      "image/svg+xml",
    ];
    const compTypesInput = el("textarea", {
      id: "set-comp-types",
      rows: "3",
      spellcheck: false,
      class: "mono",
      placeholder: "text/\napplication/json",
    });
    compTypesInput.value = Array.isArray(compCfg.content_types)
      ? compCfg.content_types.join("\n")
      : DEFAULT_COMP_TYPES.join("\n");
    const compressionSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-comp-title" },
      el("h3", { id: "set-comp-title", text: "Response compression" }),
      checkboxField(
        "Enable on-the-fly response compression",
        compEnabledCheckbox,
        "Compress matching response bodies with Brotli or Gzip based on Accept-Encoding."
      ),
      el(
        "div",
        { class: "form-grid form-grid-upstream" },
        checkboxField("Enable Gzip", compGzipCheckbox),
        checkboxField("Enable Brotli", compBrotliCheckbox),
        field(
          "Minimum response size (bytes)",
          compMinBytesInput,
          "Responses smaller than this threshold are sent uncompressed (default 1024)."
        )
      ),
      field(
        "Compressible content types (one per line)",
        compTypesInput,
        "Prefixes like text/ or exact media types like application/json."
      )
    );
    body.appendChild(compressionSection);

    const fpCfg = settings && settings.fingerprint ? settings.fingerprint : {};
    const fpEnabledCheckbox = el("input", { id: "set-fp-enabled", type: "checkbox" });
    fpEnabledCheckbox.checked = Boolean(fpCfg.enabled);
    const fpBlockedJa4hInput = el("textarea", {
      id: "set-fp-blocked-ja4h",
      rows: "2",
      spellcheck: false,
      class: "mono",
    });
    fpBlockedJa4hInput.value = Array.isArray(fpCfg.blocked_ja4h)
      ? fpCfg.blocked_ja4h.join("\n")
      : "";
    const fpChallengeJa4hInput = el("textarea", {
      id: "set-fp-challenge-ja4h",
      rows: "2",
      spellcheck: false,
      class: "mono",
    });
    fpChallengeJa4hInput.value = Array.isArray(fpCfg.challenge_ja4h)
      ? fpCfg.challenge_ja4h.join("\n")
      : "";
    const fpBlockedTlsInput = el("textarea", {
      id: "set-fp-blocked-tls",
      rows: "2",
      spellcheck: false,
      class: "mono",
    });
    fpBlockedTlsInput.value = Array.isArray(fpCfg.blocked_tls_profiles)
      ? fpCfg.blocked_tls_profiles.join("\n")
      : "";
    const fingerprintSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-fp-title" },
      el("h3", { id: "set-fp-title", text: "Client fingerprinting (JA4H / TLS)" }),
      checkboxField(
        "Enable client fingerprint policy",
        fpEnabledCheckbox,
        "Block or challenge clients matching configured JA4H HTTP or TLS profiles."
      ),
      field("Blocked JA4H fingerprints (one per line)", fpBlockedJa4hInput),
      field("Challenged JA4H fingerprints (one per line)", fpChallengeJa4hInput),
      field("Blocked TLS profiles (one per line)", fpBlockedTlsInput)
    );
    body.appendChild(fingerprintSection);

    const acmeCfg = acme || {};
    const acmeEmailInput = el("input", {
      id: "set-acme-email",
      type: "email",
      placeholder: "admin@example.com",
      spellcheck: false,
      autocomplete: "off",
    });
    if (acmeCfg.email) acmeEmailInput.value = String(acmeCfg.email);
    const acmeDirectoryInput = el("input", {
      id: "set-acme-directory",
      type: "url",
      placeholder: "https://acme-v02.api.letsencrypt.org/directory",
      spellcheck: false,
      autocomplete: "off",
    });
    if (acmeCfg.directory_url) acmeDirectoryInput.value = String(acmeCfg.directory_url);
    const acmeSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-acme-title" },
      el("h3", { id: "set-acme-title", text: "Let's Encrypt / ACME" }),
      el(
        "p",
        {
          class: "hint",
          text: "Configure ACME HTTP-01 certificate issuance and renewal. Leave email empty to disable ACME; port 80 must be reachable from the internet.",
        }
      ),
      el(
        "div",
        { class: "form-grid form-grid-upstream" },
        field(
          "ACME account email",
          acmeEmailInput,
          "Required for Let's Encrypt issuance and renewal notifications."
        ),
        field(
          "ACME directory URL",
          acmeDirectoryInput,
          "Leave empty for Let's Encrypt production; use the staging directory for testing."
        )
      )
    );
    body.appendChild(acmeSection);

    const alCfg = settings && settings.alerting ? settings.alerting : {};
    const hasSavedWebhook = Boolean(alCfg.has_webhook_url);
    const hasSavedTgToken = Boolean(alCfg.has_telegram_bot_token);
    const alEnabledCheckbox = el("input", { id: "set-al-enabled", type: "checkbox" });
    alEnabledCheckbox.checked = Boolean(alCfg.enabled);
    const alWebhookInput = el("input", {
      id: "set-al-webhook",
      type: "text",
      placeholder: hasSavedWebhook
        ? t("Leave empty to keep saved value.")
        : "https://example.com/webhook",
      spellcheck: false,
      autocomplete: "off",
    });
    const alClearWebhookCheckbox = el("input", { id: "set-al-clear-webhook", type: "checkbox" });
    const alTgTokenInput = el("input", {
      id: "set-al-tg-token",
      type: "password",
      placeholder: hasSavedTgToken
        ? t("Leave empty to keep saved value.")
        : "Telegram bot token",
      spellcheck: false,
      autocomplete: "off",
    });
    const alClearTgTokenCheckbox = el("input", { id: "set-al-clear-tg-token", type: "checkbox" });
    const alTgChatInput = el("input", {
      id: "set-al-tg-chat",
      type: "text",
      placeholder: "Chat ID or @channel",
      spellcheck: false,
      autocomplete: "off",
    });
    if (alCfg.telegram_chat_id) alTgChatInput.value = String(alCfg.telegram_chat_id);
    const alWindowInput = el("input", {
      id: "set-al-window",
      type: "number",
      min: "5",
      max: "3600",
      step: "1",
      placeholder: "60",
    });
    if (alCfg.window_secs != null) alWindowInput.value = String(alCfg.window_secs);
    const alThresholdInput = el("input", {
      id: "set-al-threshold",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "20",
    });
    if (alCfg.block_threshold != null) alThresholdInput.value = String(alCfg.block_threshold);
    const alCooldownInput = el("input", {
      id: "set-al-cooldown",
      type: "number",
      min: "0",
      max: "3600",
      step: "1",
      placeholder: "60",
    });
    if (alCfg.cooldown_secs != null) alCooldownInput.value = String(alCfg.cooldown_secs);
    const alReasonsInput = el("textarea", {
      id: "set-al-reasons",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "waf\nblacklist\nresponse_leak",
    });
    alReasonsInput.value = Array.isArray(alCfg.watch_reasons)
      ? alCfg.watch_reasons.join("\n")
      : "";
    const alNewIpCheckbox = el("input", { id: "set-al-new-ip", type: "checkbox" });
    alNewIpCheckbox.checked = Boolean(alCfg.alert_new_ip);
    const alTestFeedback = el("p", {
      id: "set-al-test-result",
      class: "hint",
      role: "status",
      hidden: true,
    });
    const alTestBtn = el("button", {
      id: "set-al-test",
      type: "button",
      class: "btn btn-small",
      text: "Send test alert",
    });
    const alertHistoryList = el("div", { id: "set-al-history", class: "alert-history" });

    async function loadAlertHistory() {
      clear(alertHistoryList);
      alertHistoryList.appendChild(el("p", { class: "hint", text: "Loading alerts…" }));
      try {
        const data = await api("/api/alerts/history");
        const entries = Array.isArray(data && data.entries) ? data.entries : [];
        clear(alertHistoryList);
        if (!entries.length) {
          alertHistoryList.appendChild(el("p", { class: "hint", text: "No alerts sent yet." }));
          return;
        }
        const list = el("ul", { class: "analytics-list" });
        for (const item of entries) {
          const delivered = Array.isArray(item.delivered_channels) ? item.delivered_channels : [];
          const failed = Array.isArray(item.failed_channels) ? item.failed_channels : [];
          const meta = delivered.length
            ? tf("sent: {channels}", { channels: delivered.join(", ") })
            : failed.length
              ? tf("failed: {channels}", { channels: failed.join(", ") })
              : "recorded";
          list.appendChild(
            el(
              "li",
              null,
              el(
                "span",
                {
                  class: "analytics-name",
                  text: `${formatLogTime(item.timestamp_unix)} · ${String(item.event || "alert")}`,
                }
              ),
              el("span", { class: "analytics-count", text: meta }),
              el("span", { class: "alert-summary", text: String(item.summary || "") })
            )
          );
        }
        alertHistoryList.appendChild(list);
      } catch (err) {
        if (err.status === 401) return;
        clear(alertHistoryList);
        alertHistoryList.appendChild(
          el("p", { class: "hint", text: err.message || "Failed to load alert history." })
        );
      }
    }

    alTestBtn.addEventListener("click", async () => {
      setPending(alTestBtn, true, "Sending…", "Send test alert");
      alTestFeedback.hidden = true;
      try {
        const result = await api("/api/alerts/test", { method: "POST" });
        const delivered = Array.isArray(result && result.delivered_channels)
          ? result.delivered_channels
          : [];
        const errors = Array.isArray(result && result.errors) ? result.errors : [];
        if (delivered.length) {
          alTestFeedback.textContent = tf("Test alert sent via {channels}.", {
            channels: delivered.join(", "),
          });
          alTestFeedback.className = "hint alert-result-ok";
          toast("Test alert sent.", "ok");
        } else {
          alTestFeedback.textContent = errors.length
            ? tf("Test alert failed: {error}", { error: errors.join("; ") })
            : "Test alert failed.";
          alTestFeedback.className = "hint alert-result-error";
          toast("Test alert failed.", "error");
        }
        alTestFeedback.hidden = false;
        await loadAlertHistory();
      } catch (err) {
        if (err.status === 401) return;
        alTestFeedback.textContent = err.message || "Test alert failed.";
        alTestFeedback.className = "hint alert-result-error";
        alTestFeedback.hidden = false;
      } finally {
        setPending(alTestBtn, false, "Sending…", "Send test alert");
      }
    });

    const alertingSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-alerting-title" },
      el("h3", { id: "set-alerting-title", text: "Alerting" }),
      el(
        "p",
        {
          class: "hint",
          text: "Send webhook or Telegram notifications when blocks spike or watched reasons trigger.",
        }
      ),
      checkboxField(
        "Enable alerting",
        alEnabledCheckbox,
        "Requires a webhook URL or a Telegram bot token and chat ID."
      ),
      field(
        hasSavedWebhook ? `${t("Webhook URL")} (${t("Saved")})` : "Webhook URL",
        alWebhookInput,
        "Optional HTTP(S) endpoint that receives alert JSON payloads."
      ),
      hasSavedWebhook ? checkboxField("Clear saved webhook URL", alClearWebhookCheckbox) : null,
      el(
        "div",
        { class: "form-grid form-grid-upstream" },
        field(
          hasSavedTgToken ? `${t("Telegram bot token")} (${t("Saved")})` : "Telegram bot token",
          alTgTokenInput,
          "Optional Telegram bot token from BotFather."
        ),
        field("Telegram chat ID", alTgChatInput, "Chat ID or @channel receiving Telegram alerts.")
      ),
      hasSavedTgToken ? checkboxField("Clear saved Telegram token", alClearTgTokenCheckbox) : null,
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field("Block alert window (s)", alWindowInput, "Observe blocked requests over this sliding window (5–3600s)."),
        field("Block alert threshold", alThresholdInput, "Alert when blocked requests reach this count in the window."),
        field("Alert cooldown (s)", alCooldownInput, "Minimum seconds between repeat alerts (0–3600).")
      ),
      field(
        "Watched reasons (one per line)",
        alReasonsInput,
        "Send an immediate alert when any listed log reason occurs (e.g. waf, blacklist, response_leak, upstream_5xx)."
      ),
      checkboxField(
        "Alert on new attacker IP",
        alNewIpCheckbox,
        "Send an alert the first time a blocked request is seen from an IP."
      ),
      el("div", { class: "form-actions-inline" }, alTestBtn),
      alTestFeedback,
      el("h4", { class: "sub-title", text: "Recent alerts" }),
      alertHistoryList
    );
    body.appendChild(alertingSection);
    void loadAlertHistory();

    const syCfg = settings && settings.syslog ? settings.syslog : {};
    const syEnabledCheckbox = el("input", { id: "set-syslog-enabled", type: "checkbox" });
    syEnabledCheckbox.checked = Boolean(syCfg.enabled);
    const syHostInput = el("input", {
      id: "set-syslog-host",
      type: "text",
      spellcheck: false,
      placeholder: "127.0.0.1",
    });
    syHostInput.value = syCfg.host ? String(syCfg.host) : "127.0.0.1";
    const syPortInput = el("input", {
      id: "set-syslog-port",
      type: "number",
      min: "1",
      max: "65535",
      step: "1",
      placeholder: "514",
    });
    syPortInput.value = String(syCfg.port != null ? syCfg.port : 514);
    const syProtocolSelect = el(
      "select",
      { id: "set-syslog-protocol" },
      el("option", { value: "udp", text: "UDP" }),
      el("option", { value: "tcp", text: "TCP" }),
      el("option", { value: "tls", text: "TLS" })
    );
    syProtocolSelect.value = syCfg.protocol === "tcp" || syCfg.protocol === "tls" ? syCfg.protocol : "udp";
    const syFormatSelect = el(
      "select",
      { id: "set-syslog-format" },
      el("option", { value: "rfc5424", text: "RFC5424 (JSON message)" }),
      el("option", { value: "json", text: "Raw JSON line" })
    );
    syFormatSelect.value = syCfg.format === "json" ? "json" : "rfc5424";
    const syFacilitySelect = el(
      "select",
      { id: "set-syslog-facility" },
      el("option", { value: "16", text: "local0 (16)" }),
      el("option", { value: "17", text: "local1 (17)" }),
      el("option", { value: "18", text: "local2 (18)" }),
      el("option", { value: "19", text: "local3 (19)" }),
      el("option", { value: "20", text: "local4 (20)" }),
      el("option", { value: "21", text: "local5 (21)" }),
      el("option", { value: "22", text: "local6 (22)" }),
      el("option", { value: "23", text: "local7 (23)" }),
      el("option", { value: "1", text: "user (1)" }),
      el("option", { value: "3", text: "daemon (3)" })
    );
    syFacilitySelect.value = String(syCfg.facility != null ? syCfg.facility : 16);
    if (!syFacilitySelect.value) syFacilitySelect.value = "16";
    const syAppNameInput = el("input", {
      id: "set-syslog-app",
      type: "text",
      spellcheck: false,
      placeholder: "rwaf",
    });
    syAppNameInput.value = syCfg.app_name ? String(syCfg.app_name) : "rwaf";
    const syAppLogsCheckbox = el("input", { id: "set-syslog-app-logs", type: "checkbox" });
    syAppLogsCheckbox.checked = syCfg.send_app_logs !== false;
    const syRequestLogsCheckbox = el("input", { id: "set-syslog-req-logs", type: "checkbox" });
    syRequestLogsCheckbox.checked = syCfg.send_request_logs !== false;
    const syInsecureCheckbox = el("input", { id: "set-syslog-insecure", type: "checkbox" });
    syInsecureCheckbox.checked = Boolean(syCfg.insecure_skip_verify);
    const syslogSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-syslog-title" },
      el("h3", { id: "set-syslog-title", text: "Syslog" }),
      el("p", {
        class: "hint",
        text: "Forward application and request logs to an external syslog server in addition to existing stdout/file logs, admin logs, and exports.",
      }),
      checkboxField(
        "Enable syslog",
        syEnabledCheckbox,
        "Syslog is optional; existing logging remains active."
      ),
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field("Syslog host", syHostInput, "Hostname or IP of the syslog server."),
        field("Syslog port", syPortInput, "UDP/TCP port (514 is standard)."),
        field("Syslog protocol", syProtocolSelect, "UDP datagrams, TCP lines, or TLS over TCP.")
      ),
      el(
        "div",
        { class: "form-grid form-grid-upstream" },
        field("Syslog format", syFormatSelect, "RFC5424 header with JSON message, or raw JSON line."),
        field("Syslog facility", syFacilitySelect, "Syslog facility used in the PRI value."),
        field("Syslog app name", syAppNameInput, "APP-NAME value in the syslog header.")
      ),
      el(
        "div",
        { class: "form-grid" },
        checkboxField(
          "Send application logs",
          syAppLogsCheckbox,
          "Mirror structured tracing logs to syslog."
        ),
        checkboxField(
          "Send request logs",
          syRequestLogsCheckbox,
          "Send structured access/request log entries to syslog."
        )
      ),
      checkboxField(
        "Skip TLS certificate verification (insecure)",
        syInsecureCheckbox,
        "Only for self-signed syslog TLS endpoints. Prefer a trusted certificate."
      )
    );
    body.appendChild(syslogSection);

    const icapCfg = settings && settings.icap && settings.icap.client ? settings.icap.client : {};
    const icapEnabledCheckbox = el("input", { id: "set-icap-enabled", type: "checkbox" });
    icapEnabledCheckbox.checked = Boolean(icapCfg.enabled);
    const icapHostInput = el("input", {
      id: "set-icap-host",
      type: "text",
      spellcheck: false,
      placeholder: "127.0.0.1",
    });
    icapHostInput.value = icapCfg.host ? String(icapCfg.host) : "127.0.0.1";
    const icapPortInput = el("input", {
      id: "set-icap-port",
      type: "number",
      min: "1",
      max: "65535",
      step: "1",
      placeholder: "1344",
    });
    icapPortInput.value = String(icapCfg.port != null ? icapCfg.port : 1344);
    const icapReqmodInput = el("input", {
      id: "set-icap-reqmod",
      type: "text",
      spellcheck: false,
      placeholder: "/reqmod",
    });
    icapReqmodInput.value = icapCfg.reqmod_path ? String(icapCfg.reqmod_path) : "/reqmod";
    const icapRespmodInput = el("input", {
      id: "set-icap-respmod",
      type: "text",
      spellcheck: false,
      placeholder: "/respmod",
    });
    icapRespmodInput.value = icapCfg.respmod_path ? String(icapCfg.respmod_path) : "/respmod";
    const icapReqCheckbox = el("input", { id: "set-icap-req-enabled", type: "checkbox" });
    icapReqCheckbox.checked = icapCfg.request_modification !== false;
    const icapRespCheckbox = el("input", { id: "set-icap-resp-enabled", type: "checkbox" });
    icapRespCheckbox.checked = icapCfg.response_modification !== false;
    const icapFailOpenCheckbox = el("input", { id: "set-icap-fail-open", type: "checkbox" });
    icapFailOpenCheckbox.checked = icapCfg.fail_open !== false;
    const icapTimeoutInput = el("input", {
      id: "set-icap-timeout",
      type: "number",
      min: "100",
      max: "60000",
      step: "100",
      placeholder: "5000",
    });
    icapTimeoutInput.value = String(icapCfg.timeout_ms != null ? icapCfg.timeout_ms : 5000);
    const icapMaxBodyInput = el("input", {
      id: "set-icap-max-body",
      type: "number",
      min: "1024",
      max: "67108864",
      step: "1024",
      placeholder: "4194304",
    });
    icapMaxBodyInput.value = String(
      icapCfg.max_body_bytes != null ? icapCfg.max_body_bytes : 4194304
    );
    const icapSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-icap-title" },
      el("h3", { id: "set-icap-title", text: "ICAP" }),
      el("p", {
        class: "hint",
        text: "Send requests/responses to an external ICAP server (REQMOD/RESPMOD) for content inspection. The built-in ICAP server listener is enabled with the bootstrap config.json icap.listen option.",
      }),
      checkboxField(
        "Enable ICAP client",
        icapEnabledCheckbox,
        "Optional; existing local WAF and response inspection stay active."
      ),
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field("ICAP server host", icapHostInput, "Hostname or IP of the ICAP server."),
        field("ICAP server port", icapPortInput, "ICAP TCP port (1344 is standard)."),
        field("ICAP timeout (ms)", icapTimeoutInput, "Request timeout in milliseconds (100–60000).")
      ),
      el(
        "div",
        { class: "form-grid" },
        field("REQMOD service path", icapReqmodInput, "ICAP URI path used for request modification."),
        field("RESPMOD service path", icapRespmodInput, "ICAP URI path used for response modification.")
      ),
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field(
          "Max ICAP body (bytes)",
          icapMaxBodyInput,
          "Bodies larger than this are not sent to ICAP (1024–67108864)."
        ),
        checkboxField(
          "REQMOD (request inspection)",
          icapReqCheckbox,
          "Inspect requests through the ICAP server before forwarding."
        ),
        checkboxField(
          "RESPMOD (response inspection)",
          icapRespCheckbox,
          "Inspect response bodies through the ICAP server."
        )
      ),
      checkboxField(
        "Fail open on ICAP errors",
        icapFailOpenCheckbox,
        "If ICAP is unreachable/errors, continue normally instead of returning 503."
      )
    );
    body.appendChild(icapSection);

    const rulesEditor = createRulesEditor(
      Array.isArray(settings && settings.rules) ? settings.rules : [],
      "No custom rules yet. Built-in protections stay active in Auto mode."
    );

    const crsInput = el("textarea", {
      id: "crs-import-content",
      rows: "4",
      spellcheck: false,
      class: "mono",
      placeholder:
        "SecRule ARGS \"@rx (?:union|select)\" \"id:1001,phase:2,deny,severity:'CRITICAL',t:lowercase\"",
    });
    const crsReport = el("p", { class: "hint", "aria-live": "polite" });
    const crsImportBtn = el("button", {
      type: "button",
      class: "btn btn-small",
      text: "Import CRS rules",
      onclick: async () => {
        if (!crsInput.value.trim()) {
          crsReport.textContent = t("Paste CRS SecRule lines to import.");
          crsInput.focus();
          return;
        }
        setPending(crsImportBtn, true, "Importing…", "Import CRS rules");
        try {
          const report = await api("/api/crs/import", {
            method: "POST",
            body: { content: crsInput.value },
          });
          const result = rulesEditor.addRules(report && report.rules ? report.rules : []);
          const skipped = report && Array.isArray(report.skipped) ? report.skipped.length : 0;
          const dupes = result.duplicates ? `, ${result.duplicates} duplicate IDs` : "";
          crsReport.textContent = tf(
            "Imported {added} rules ({skipped} lines skipped{dupes}). Review and save settings to apply.",
            { added: result.added, skipped: skipped, dupes: dupes }
          );
          if (result.added > 0) crsInput.value = "";
        } catch (err) {
          crsReport.textContent = err.message || t("Failed to import CRS rules.");
        } finally {
          setPending(crsImportBtn, false, "Importing…", "Import CRS rules");
        }
      },
    });
    const crsImportBlock = el(
      "div",
      { class: "form-section" },
      el("h4", { text: "Import OWASP CRS rules" }),
      field(
        "CRS SecRule content",
        crsInput,
        "Paste ModSecurity/CRS SecRule lines to import. Chained rules, @detectSQLi/@detectXSS, and unsupported variables are reported as skipped."
      ),
      crsImportBtn,
      crsReport
    );

    const rulesSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-rules-title" },
      el(
        "div",
        { class: "section-head" },
        el("h3", { id: "set-rules-title", text: "Custom WAF rules" }),
        rulesEditor.addButton
      ),
      field(
        "Rule mode",
        ruleModeSelect,
        "Keep all built-in protections on and add your own rules, or switch to a custom-only list."
      ),
      catsWrap,
      rulesEditor.node,
      crsImportBlock
    );
    body.appendChild(rulesSection);

    const errorNode = el("p", { class: "field-error", role: "alert", hidden: true });
    const successNode = el("div", { class: "alert alert-ok", role: "status", hidden: true });
    const saveBtn = el("button", { type: "submit", class: "btn btn-primary", text: "Save settings" });
    const revertBtn = el("button", { type: "button", class: "btn", text: "Revert changes", onclick: () => navigate("settings") });
    body.appendChild(errorNode);
    body.appendChild(successNode);
    body.appendChild(el("div", { class: "form-actions" }, revertBtn, saveBtn));

    function hideFeedback() {
      if (!successNode.hidden) {
        successNode.hidden = true;
        successNode.textContent = "";
      }
    }

    form.addEventListener("input", () => {
      hideFeedback();
    });

    function collectRules() {
      return rulesEditor.collect();
    }

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      setFieldError(errorNode, "");
      hideFeedback();

      const rps = Number(rpsInput.value.trim());
      if (!rpsInput.value.trim() || !Number.isInteger(rps) || rps < 1) {
        setFieldError(errorNode, "Requests per second must be a positive integer.");
        rpsInput.focus();
        return;
      }
      let burst = null;
      if (burstInput.value.trim() !== "") {
        burst = Number(burstInput.value.trim());
        if (!Number.isInteger(burst) || burst < 1) {
          setFieldError(errorNode, "Burst size must be a positive integer or left empty.");
          burstInput.focus();
          return;
        }
      }
      const threshold = Number(thresholdInput.value.trim());
      if (!thresholdInput.value.trim() || !Number.isInteger(threshold) || threshold < 1) {
        setFieldError(errorNode, "Anomaly threshold must be a positive integer.");
        thresholdInput.focus();
        return;
      }
      const paranoiaLevel = Number(paranoiaLevelInput.value.trim());
      if (!paranoiaLevelInput.value.trim() || !Number.isInteger(paranoiaLevel) || paranoiaLevel < 1 || paranoiaLevel > 4) {
        setFieldError(errorNode, "Paranoia level must be an integer between 1 and 4.");
        paranoiaLevelInput.focus();
        return;
      }
      let uriRps = null;
      if (uriRpsInput.value.trim() !== "") {
        uriRps = Number(uriRpsInput.value.trim());
        if (!Number.isInteger(uriRps) || uriRps < 1) {
          setFieldError(errorNode, "Per-URI requests per second must be a positive integer or left empty.");
          uriRpsInput.focus();
          return;
        }
      }
      let uriBurst = null;
      if (uriBurstInput.value.trim() !== "") {
        uriBurst = Number(uriBurstInput.value.trim());
        if (!Number.isInteger(uriBurst) || uriBurst < 1) {
          setFieldError(errorNode, "Per-URI burst size must be a positive integer or left empty.");
          uriBurstInput.focus();
          return;
        }
        if (uriRps === null) {
          setFieldError(errorNode, "Per-URI burst size requires per-URI requests per second.");
          uriRpsInput.focus();
          return;
        }
      }
      let maxBodyBytes = null;
      if (maxBodyInput.value.trim() !== "") {
        maxBodyBytes = Number(maxBodyInput.value.trim());
        if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 1) {
          setFieldError(errorNode, "Max request body must be a positive integer or left empty.");
          maxBodyInput.focus();
          return;
        }
      }
      let bodyInspectBytes = null;
      if (bodyInspectInput.value.trim() !== "") {
        bodyInspectBytes = Number(bodyInspectInput.value.trim());
        if (!Number.isInteger(bodyInspectBytes) || bodyInspectBytes < 1 || bodyInspectBytes > 10485760) {
          setFieldError(errorNode, "Body inspection limit must be between 1 and 10485760 bytes or left empty.");
          bodyInspectInput.focus();
          return;
        }
      }
      const parseOptHeader = (input) => {
        const val = input.value.trim();
        if (val === "") return null;
        if (/[\r\n]/.test(val)) {
          setFieldError(errorNode, "Header value must not contain CR or LF characters.");
          input.focus();
          return undefined;
        }
        return val;
      };
      const secXfo = parseOptHeader(secXfoInput);
      if (secXfo === undefined) return;
      const secReferrer = parseOptHeader(secReferrerInput);
      if (secReferrer === undefined) return;
      const secHsts = parseOptHeader(secHstsInput);
      if (secHsts === undefined) return;
      const secCsp = parseOptHeader(secCspInput);
      if (secCsp === undefined) return;

      const parseCountryList = (input) => {
        const items = parseList(input.value).map((code) => code.toUpperCase());
        for (const code of items) {
          if (!/^[A-Z]{2}$/.test(code)) {
            setFieldError(
              errorNode,
              tf("Country code '{code}' must be 2 ASCII letters (e.g. TR, US, DE).", { code: code })
            );
            input.focus();
            return null;
          }
        }
        return items;
      };
      const blockedCountries = parseCountryList(geoBlockedInput);
      if (blockedCountries === null) return;
      const allowedCountries = parseCountryList(geoAllowedInput);
      if (allowedCountries === null) return;
      const challengeCountries = parseCountryList(geoChallengeInput);
      if (challengeCountries === null) return;

      const chalDiff = Number(chalDiffInput.value.trim());
      if (!chalDiffInput.value.trim() || !Number.isInteger(chalDiff) || chalDiff < 8 || chalDiff > 24) {
        setFieldError(errorNode, "Challenge difficulty must be an integer between 8 and 24.");
        chalDiffInput.focus();
        return;
      }
      const chalTtl = Number(chalTtlInput.value.trim());
      if (!chalTtlInput.value.trim() || !Number.isInteger(chalTtl) || chalTtl < 60 || chalTtl > 86400) {
        setFieldError(errorNode, "Challenge cookie TTL must be an integer between 60 and 86400.");
        chalTtlInput.focus();
        return;
      }
      let chalScore = null;
      if (chalScoreInput.value.trim() !== "") {
        chalScore = Number(chalScoreInput.value.trim());
        if (!Number.isInteger(chalScore) || chalScore < 1) {
          setFieldError(errorNode, "Challenge score threshold must be a positive integer or left empty.");
          chalScoreInput.focus();
          return;
        }
      }
      const chalProvider = chalProviderSelect.value || "pow";
      const chalSiteKey = chalSiteKeyInput.value.trim();
      const chalSecretKey = chalSecretKeyInput.value.trim();
      const chalClearSecret = hasSavedChallengeSecret && chalClearSecretCheckbox.checked;
      const effectiveHasChalSecret =
        Boolean(chalSecretKey) || (hasSavedChallengeSecret && !chalClearSecret);
      if (chalEnabledCheckbox.checked && chalProvider !== "pow") {
        if (!chalSiteKey || /\s/.test(chalSiteKey)) {
          setFieldError(errorNode, "Challenge site key is required for CAPTCHA providers.");
          chalSiteKeyInput.focus();
          return;
        }
        if (!effectiveHasChalSecret || /\s/.test(chalSecretKey)) {
          setFieldError(errorNode, "Challenge secret key is required for CAPTCHA providers.");
          chalSecretKeyInput.focus();
          return;
        }
      }
      const parsedGlobalBi = validateBodyInspectionInputs(biExcludedInput, biTypesInput, errorNode);
      if (!parsedGlobalBi) return;
      let rules;
      try {
        rules = collectRules();
      } catch (err) {
        setFieldError(errorNode, err.message);
        return;
      }
      const splitLines = (value) =>
        value
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean);
      const stripHeaders = splitLines(rhStripInput.value);
      for (const h of stripHeaders) {
        if (!/^[A-Za-z0-9_-]+$/.test(h)) {
          setFieldError(errorNode, "Invalid header name in request header cleanup list.");
          rhStripInput.focus();
          return;
        }
      }
      let rpMaxBytes = 262144;
      if (rpMaxInput.value.trim() !== "") {
        rpMaxBytes = Number(rpMaxInput.value.trim());
        if (!Number.isInteger(rpMaxBytes) || rpMaxBytes < 1024 || rpMaxBytes > 5242880) {
          setFieldError(errorNode, "Response inspection limit must be between 1024 and 5242880 bytes.");
          rpMaxInput.focus();
          return;
        }
      }
      const rpTypes = splitLines(rpTypesInput.value);
      for (const ct of rpTypes) {
        if (!/^[A-Za-z0-9.+-]+\/[A-Za-z0-9.+*-]*$/.test(ct)) {
          setFieldError(errorNode, "Invalid content type in response inspection list.");
          rpTypesInput.focus();
          return;
        }
      }
      const rpCustomRules = [];
      for (const line of splitLines(rpCustomInput.value)) {
        const parts = line.split("|").map((p) => p.trim());
        if (parts.length < 3 || !parts[0] || !parts[1] || !parts.slice(2).join("|").trim()) {
          setFieldError(errorNode, "Custom leak rule must be in 'id | name | regex' format.");
          rpCustomInput.focus();
          return;
        }
        rpCustomRules.push({
          id: parts[0],
          name: parts[1],
          pattern: parts.slice(2).join("|").trim(),
          enabled: true,
        });
      }
      const rpDisabledBuiltins = BUILTIN_LEAK_RULES.filter(
        (rule) => !rpBuiltinBoxes[rule.id].checked
      ).map((rule) => rule.id);
      const compMinRaw = compMinBytesInput.value.trim();
      const compMinBytes = compMinRaw === "" ? 1024 : Number(compMinRaw);
      if (!Number.isInteger(compMinBytes) || compMinBytes < 0) {
        setFieldError(errorNode, "Compression minimum size must be a non-negative integer.");
        compMinBytesInput.focus();
        return;
      }
      const compTypes = splitLines(compTypesInput.value);
      for (const ct of compTypes) {
        if (!/^[A-Za-z0-9.+-]+\/[A-Za-z0-9.+*-]*$/.test(ct)) {
          setFieldError(errorNode, "Invalid content type in compression list.");
          compTypesInput.focus();
          return;
        }
      }
      const acmeEmail = acmeEmailInput.value.trim();
      const acmeDirectory = acmeDirectoryInput.value.trim();
      if (
        acmeEmail &&
        (acmeEmail.length > 254 ||
          !/^[^\s@]+@[^\s@]+$/.test(acmeEmail))
      ) {
        setFieldError(errorNode, "ACME email must be a valid email address.");
        acmeEmailInput.focus();
        return;
      }
      if (
        acmeDirectory &&
        (!/^https?:\/\/\S+$/.test(acmeDirectory) || /[\r\n]/.test(acmeDirectory))
      ) {
        setFieldError(
          errorNode,
          "ACME directory URL must start with http:// or https:// and contain no whitespace."
        );
        acmeDirectoryInput.focus();
        return;
      }
      if (acmeDirectory && !acmeEmail) {
        setFieldError(errorNode, "ACME email is required when a directory URL is set.");
        acmeEmailInput.focus();
        return;
      }
      const alEnabled = alEnabledCheckbox.checked;
      const alWebhook = alWebhookInput.value.trim();
      const alToken = alTgTokenInput.value.trim();
      const alChat = alTgChatInput.value.trim();
      const alClearWebhook = hasSavedWebhook && alClearWebhookCheckbox.checked;
      const alClearToken = hasSavedTgToken && alClearTgTokenCheckbox.checked;
      const effectiveHasWebhook = Boolean(alWebhook) || (hasSavedWebhook && !alClearWebhook);
      const effectiveHasToken = Boolean(alToken) || (hasSavedTgToken && !alClearToken);
      if (alWebhook && (!/^https?:\/\/\S+$/.test(alWebhook) || /[\r\n]/.test(alWebhook))) {
        setFieldError(errorNode, "Webhook URL must start with http:// or https:// and contain no whitespace.");
        alWebhookInput.focus();
        return;
      }
      if (effectiveHasToken || alChat) {
        if (!effectiveHasToken || !alChat) {
          setFieldError(errorNode, "Both Telegram bot token and chat ID are required.");
          (effectiveHasToken ? alTgChatInput : alTgTokenInput).focus();
          return;
        }
        if (/\s/.test(alToken) || /\s/.test(alChat)) {
          setFieldError(errorNode, "Telegram bot token and chat ID must not contain whitespace.");
          (alToken ? alTgTokenInput : alTgChatInput).focus();
          return;
        }
      }
      if (alEnabled && !alWebhook && !(alToken && alChat)) {
        setFieldError(errorNode, "Enable alerting requires a webhook URL or Telegram bot token and chat ID.");
        alWebhookInput.focus();
        return;
      }
      const parseAlertInt = (input, min, max, fallback, label) => {
        const raw = input.value.trim();
        if (raw === "") return fallback;
        const num = Number(raw);
        if (!Number.isInteger(num) || num < min || num > max) {
          setFieldError(errorNode, tf("{label} must be an integer between {min} and {max}.", { label: label, min: min, max: max }));
          input.focus();
          return undefined;
        }
        return num;
      };
      const alWindow = parseAlertInt(alWindowInput, 5, 3600, 60, "Block alert window");
      if (alWindow === undefined) return;
      const alThreshold = parseAlertInt(alThresholdInput, 1, 1000000, 20, "Block alert threshold");
      if (alThreshold === undefined) return;
      const alCooldown = parseAlertInt(alCooldownInput, 0, 3600, 60, "Alert cooldown");
      if (alCooldown === undefined) return;
      const alReasons = splitLines(alReasonsInput.value).map((reason) => reason.toLowerCase());
      for (const reason of alReasons) {
        if (!/^[a-z0-9_-]{1,64}$/.test(reason)) {
          setFieldError(errorNode, "Invalid reason in watched reasons list.");
          alReasonsInput.focus();
          return;
        }
      }
      const icapHost = icapHostInput.value.trim();
      const icapPortRaw = icapPortInput.value.trim();
      const icapPort = Number(icapPortRaw);
      const icapReqmod = icapReqmodInput.value.trim();
      const icapRespmod = icapRespmodInput.value.trim();
      const icapTimeout = Number(icapTimeoutInput.value.trim());
      const icapMaxBody = Number(icapMaxBodyInput.value.trim());
      if (!icapHost || icapHost.length > 255 || /\s/.test(icapHost)) {
        setFieldError(errorNode, "ICAP host must be a non-empty hostname or IP without whitespace.");
        icapHostInput.focus();
        return;
      }
      if (!icapPortRaw || !Number.isInteger(icapPort) || icapPort < 1 || icapPort > 65535) {
        setFieldError(errorNode, "ICAP port must be an integer between 1 and 65535.");
        icapPortInput.focus();
        return;
      }
      for (const [label, value, input] of [
        ["REQMOD service path", icapReqmod, icapReqmodInput],
        ["RESPMOD service path", icapRespmod, icapRespmodInput],
      ]) {
        if (!value.startsWith("/") || value.length > 256 || /\s/.test(value)) {
          setFieldError(
            errorNode,
            `${label} must start with '/' and contain no whitespace.`
          );
          input.focus();
          return;
        }
      }
      if (!Number.isInteger(icapTimeout) || icapTimeout < 100 || icapTimeout > 60000) {
        setFieldError(errorNode, "ICAP timeout must be an integer between 100 and 60000 ms.");
        icapTimeoutInput.focus();
        return;
      }
      if (!Number.isInteger(icapMaxBody) || icapMaxBody < 1024 || icapMaxBody > 67108864) {
        setFieldError(errorNode, "ICAP max body must be between 1024 and 67108864 bytes.");
        icapMaxBodyInput.focus();
        return;
      }
      const syHost = syHostInput.value.trim();
      const syPortRaw = syPortInput.value.trim();
      const syPort = Number(syPortRaw);
      const syAppName = syAppNameInput.value.trim();
      if (!syHost || syHost.length > 255 || /\s/.test(syHost)) {
        setFieldError(errorNode, "Syslog host must be a non-empty hostname or IP without whitespace.");
        syHostInput.focus();
        return;
      }
      if (!syPortRaw || !Number.isInteger(syPort) || syPort < 1 || syPort > 65535) {
        setFieldError(errorNode, "Syslog port must be an integer between 1 and 65535.");
        syPortInput.focus();
        return;
      }
      if (!/^[A-Za-z0-9_.-]{1,48}$/.test(syAppName)) {
        setFieldError(errorNode, "Syslog app name must be 1-48 ASCII letters, digits, '.', '_' or '-'.");
        syAppNameInput.focus();
        return;
      }
      const ipFeeds = [];
      for (const entry of feedEntries) {
        const name = entry.nameInput.value.trim();
        const url = entry.urlInput.value.trim();
        const refreshRaw = entry.refreshInput.value.trim();
        const refreshHours = Number(refreshRaw === "" ? "6" : refreshRaw);
        if (!name) {
          setFieldError(errorNode, "IP feed name is required.");
          entry.nameInput.focus();
          return;
        }
        if (!/^https?:\/\/\S+$/.test(url) || /[\r\n]/.test(url)) {
          setFieldError(
            errorNode,
            "IP feed URL must start with http:// or https:// and contain no whitespace."
          );
          entry.urlInput.focus();
          return;
        }
        if (!Number.isInteger(refreshHours) || refreshHours < 1 || refreshHours > 168) {
          setFieldError(
            errorNode,
            "IP feed refresh hours must be an integer between 1 and 168."
          );
          entry.refreshInput.focus();
          return;
        }
        ipFeeds.push({
          id: entry.id,
          name: name,
          url: url,
          format: entry.formatSelect.value === "plain" ? "plain" : "spamhaus_drop",
          enabled: entry.enabledCheckbox.checked,
          refresh_hours: refreshHours,
        });
      }
      const payload = {
        rate_limit: {
          requests_per_second: rps,
          burst_size: burst,
          uri_requests_per_second: uriRps,
          uri_burst_size: uriBurst,
          rules: settings && settings.rate_limit && Array.isArray(settings.rate_limit.rules)
            ? settings.rate_limit.rules
            : [],
          brute_force:
            settings && settings.rate_limit && Array.isArray(settings.rate_limit.brute_force)
              ? settings.rate_limit.brute_force
              : [],
        },
        blacklist_ips: splitLines(blacklistInput.value),
        allowlist_ips: splitLines(allowlistInput.value),
        trusted_proxies: splitLines(trustedProxiesInput.value),
        ip_feeds: ipFeeds,
        threshold: threshold,
        paranoia_level: paranoiaLevel,
        rules: rules,
        mode: modeSelect.value === "monitor" ? "monitor" : "block",
        max_request_body_bytes: maxBodyBytes,
        body_inspection_limit_bytes: bodyInspectBytes,
        security_headers: {
          enabled: secEnabledCheckbox.checked,
          strip_server_headers: secStripCheckbox.checked,
          x_content_type_options_nosniff: secNosniffCheckbox.checked,
          x_frame_options: secXfo,
          referrer_policy: secReferrer,
          hsts: secHsts,
          content_security_policy: secCsp,
        },
        geoip: {
          blocked_countries: blockedCountries,
          allowed_countries: allowedCountries,
          challenge_countries: challengeCountries,
        },
        challenge: {
          enabled: chalEnabledCheckbox.checked,
          provider: chalProvider,
          site_key: chalSiteKey || null,
          secret_key: chalSecretKey || null,
          difficulty_bits: chalDiff,
          cookie_ttl_secs: chalTtl,
          score_threshold: chalScore,
        },
        rule_mode: ruleModeSelect.value === "custom_only" ? "custom_only" : "auto",
        disabled_builtin_categories: globalCats.getDisabled(),
        body_inspection: {
          mode: biModeSelect.value,
          content_types: parsedGlobalBi.contentTypes,
          excluded_paths: parsedGlobalBi.excludedPaths,
          inspect_multipart: biMultipartCheckbox.checked,
        },
        request_headers: {
          enabled: rhEnabledCheckbox.checked,
          strip_spoofing_headers: rhSpoofCheckbox.checked,
          strip_headers: stripHeaders,
        },
        honeypot: settings && settings.honeypot ? settings.honeypot : {},
        response_inspection: {
          enabled: rpEnabledCheckbox.checked,
          hide_upstream_errors: rpHideCheckbox.checked,
          inspect_body_leaks: rpBodyCheckbox.checked,
          mode: rpModeSelect.value === "monitor" ? "monitor" : "mask",
          max_inspect_bytes: rpMaxBytes,
          content_types: rpTypes,
          custom_rules: rpCustomRules,
          disabled_builtin_rules: rpDisabledBuiltins,
        },
        fingerprint: {
          enabled: fpEnabledCheckbox.checked,
          blocked_ja4h: splitLines(fpBlockedJa4hInput.value),
          challenge_ja4h: splitLines(fpChallengeJa4hInput.value),
          blocked_tls_profiles: splitLines(fpBlockedTlsInput.value),
        },
        compression: {
          enabled: compEnabledCheckbox.checked,
          gzip: compGzipCheckbox.checked,
          brotli: compBrotliCheckbox.checked,
          min_bytes: compMinBytes,
          content_types: compTypes,
        },
        alerting: {
          enabled: alEnabled,
          webhook_url: alWebhook || null,
          telegram_bot_token: alToken || null,
          telegram_chat_id: alChat || null,
          window_secs: alWindow,
          block_threshold: alThreshold,
          cooldown_secs: alCooldown,
          watch_reasons: alReasons,
          alert_new_ip: alNewIpCheckbox.checked,
        },
        syslog: {
          enabled: syEnabledCheckbox.checked,
          host: syHost,
          port: syPort,
          protocol:
            syProtocolSelect.value === "tcp"
              ? "tcp"
              : syProtocolSelect.value === "tls"
                ? "tls"
                : "udp",
          format: syFormatSelect.value === "json" ? "json" : "rfc5424",
          facility: Number(syFacilitySelect.value) || 16,
          app_name: syAppName,
          send_app_logs: syAppLogsCheckbox.checked,
          send_request_logs: syRequestLogsCheckbox.checked,
          insecure_skip_verify: syInsecureCheckbox.checked,
        },
        icap: {
          client: {
            enabled: icapEnabledCheckbox.checked,
            host: icapHost,
            port: icapPort,
            reqmod_path: icapReqmod,
            respmod_path: icapRespmod,
            request_modification: icapReqCheckbox.checked,
            response_modification: icapRespCheckbox.checked,
            timeout_ms: icapTimeout,
            max_body_bytes: icapMaxBody,
            fail_open: icapFailOpenCheckbox.checked,
          },
        },
        connection_pool:
          settings && settings.connection_pool
            ? settings.connection_pool
            : {
                idle_timeout_secs: null,
                tcp_keepalive_idle_secs: null,
                tcp_keepalive_interval_secs: null,
                tcp_keepalive_count: null,
              },
        clear_webhook_url: alClearWebhook,
        clear_telegram_bot_token: alClearToken,
        clear_challenge_secret_key: chalClearSecret,
      };

      setPending(saveBtn, true, "Saving…", "Save settings");
      try {
        await api("/api/settings", { method: "PUT", body: payload });
        await api("/api/acme/settings", {
          method: "PUT",
          body: {
            email: acmeEmail || null,
            directory_url: acmeDirectory || null,
          },
        });
        savedFeedIds.clear();
        for (const feed of ipFeeds) savedFeedIds.add(feed.id);
        successNode.textContent = t("Settings saved and applied live.");
        successNode.hidden = false;
        toast("Settings saved and applied.", "ok");
      } catch (err) {
        if (err.status !== 401) setFieldError(errorNode, err.message || "Failed to save settings.");
      } finally {
        setPending(saveBtn, false, "Saving…", "Save settings");
      }
    });

    return form;
  }

  async function renderSettings(mount, seq) {
    mount.appendChild(
      pageHeader(
        "Policy",
        "Settings",
        "WAF rule engine, IP access control, TLS, integrations and security settings. Changes apply live."
      )
    );
    const body = el("div", { class: "view-body" });
    mount.appendChild(body);
    body.appendChild(loadingBlock("Loading settings…"));

    let settings;
    let acme;
    let feedStatus;
    try {
      const results = await Promise.all([
        api("/api/settings"),
        api("/api/acme/settings"),
        api("/api/ip-feeds/status"),
      ]);
      settings = results[0];
      acme = results[1];
      feedStatus = results[2];
    } catch (err) {
      if (seq !== state.renderSeq || err.status === 401) return;
      clear(body);
      body.appendChild(errorBlock(err.message || "Failed to load settings.", () => navigate("settings")));
      return;
    }
    if (seq !== state.renderSeq) return;
    state.settings = settings;
    clear(body);
    body.appendChild(
      buildSettingsForm(
        settings,
        acme,
        feedStatus && Array.isArray(feedStatus.feeds) ? feedStatus.feeds : []
      )
    );

    // ---- Operations & Security tools (Faz 3) ----
    const opsPanel = el("section", { class: "panel", "aria-labelledby": "ops-tools-title" });
    opsPanel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Operations & Security" }),
          el("h2", { id: "ops-tools-title", text: "WAF dry-run rule tester" })
        )
      )
    );
    const drMethod = el(
      "select",
      { id: "dr-method" },
      el("option", { value: "GET", text: "GET" }),
      el("option", { value: "POST", text: "POST" }),
      el("option", { value: "PUT", text: "PUT" }),
      el("option", { value: "DELETE", text: "DELETE" })
    );
    const drHost = el("input", { id: "dr-host", type: "text", placeholder: "app.example.com" });
    const drPath = el("input", { id: "dr-path", type: "text", value: "/", class: "mono" });
    const drQuery = el("input", { id: "dr-query", type: "text", placeholder: "q=1 OR 1=1", class: "mono" });
    const drContentType = el("input", { id: "dr-ct", type: "text", placeholder: "application/json", class: "mono" });
    const drHeaders = el("textarea", { id: "dr-headers", rows: "2", class: "mono", placeholder: "User-Agent: sqlmap/1.7" });
    const drBody = el("textarea", { id: "dr-body", rows: "2", class: "mono" });
    const drResult = el("div", { class: "hint", role: "status" });
    const drBtn = el("button", {
      type: "button",
      class: "btn btn-primary",
      text: "Run WAF test",
      onclick: async () => {
        const hdrs = drHeaders.value
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean)
          .map((line) => {
            const idx = line.indexOf(":");
            return idx > 0 ? [line.slice(0, idx).trim(), line.slice(idx + 1).trim()] : null;
          })
          .filter(Boolean);
        setPending(drBtn, true, "Loading…", "Run WAF test");
        try {
          const res = await api("/api/waf/test", {
            method: "POST",
            body: {
              method: drMethod.value,
              host: drHost.value.trim() || null,
              path: drPath.value.trim() || "/",
              query: drQuery.value.trim() || null,
              headers: hdrs,
              content_type: drContentType.value.trim() || null,
              body: drBody.value || null,
            },
          });
          clear(drResult);
          const rules = Array.isArray(res.matched_rules)
            ? res.matched_rules.map((r) => `${r.id} (+${r.score})`).join(", ")
            : "";
          drResult.appendChild(
            badge(res.blocked ? "block" : res.would_block ? "monitor" : "allow", res.blocked ? "danger" : res.would_block ? "warn" : "ok")
          );
          drResult.appendChild(
            el("span", {
              class: "mono",
              text: ` score=${res.score} mode=${res.mode} ja4h=${res.ja4h}${rules ? ` · ${rules}` : ""}`,
            })
          );
        } catch (err) {
          if (err.status !== 401) {
            clear(drResult);
            drResult.appendChild(el("span", { class: "error-text", text: err.message || t("Failed to run WAF test.") }));
          }
        } finally {
          setPending(drBtn, false, "Loading…", "Run WAF test");
        }
      },
    });
    opsPanel.appendChild(
      el(
        "div",
        { class: "form-body" },
        el("p", {
          class: "hint",
          text: "Test a synthetic HTTP request against the live WAF without logging, alerting, or banning.",
        }),
        el("div", { class: "form-grid form-grid-3" }, field("Method", drMethod), field("Host", drHost), field("Path", drPath)),
        el("div", { class: "form-grid" }, field("Query string", drQuery), field("Content-Type", drContentType)),
        field("Headers (Name: Value, one per line)", drHeaders),
        field("Request body", drBody),
        el("div", { class: "form-actions" }, drBtn, drResult)
      )
    );
    body.appendChild(opsPanel);

    // Change admin password
    const pwPanel = el("section", { class: "panel", "aria-labelledby": "pw-panel-title" });
    pwPanel.appendChild(
      el("div", { class: "panel-head" }, el("div", null, el("h2", { id: "pw-panel-title", text: "Change admin password" })))
    );
    const pwCur = el("input", { id: "pw-current", type: "password", autocomplete: "current-password" });
    const pwNew = el("input", { id: "pw-new", type: "password", autocomplete: "new-password" });
    const pwConf = el("input", { id: "pw-confirm", type: "password", autocomplete: "new-password" });
    const pwErr = el("p", { class: "field-error", role: "alert", hidden: true });
    const pwBtn = el("button", {
      type: "button",
      class: "btn btn-primary",
      text: "Update password",
      onclick: async () => {
        setFieldError(pwErr, "");
        if (pwNew.value !== pwConf.value) {
          setFieldError(pwErr, "New passwords do not match.");
          return;
        }
        setPending(pwBtn, true, "Saving…", "Update password");
        try {
          await api("/api/account/password", {
            method: "POST",
            body: { current_password: pwCur.value, new_password: pwNew.value },
          });
          pwCur.value = "";
          pwNew.value = "";
          pwConf.value = "";
          toast("Password updated and other sessions revoked.", "ok");
        } catch (err) {
          if (err.status !== 401) setFieldError(pwErr, err.message || "Failed to update password.");
        } finally {
          setPending(pwBtn, false, "Saving…", "Update password");
        }
      },
    });
    pwPanel.appendChild(
      el(
        "div",
        { class: "form-body" },
        el("p", { class: "hint", text: "Revokes all other active sessions after saving." }),
        el("div", { class: "form-grid form-grid-3" }, field("Current password", pwCur), field("New password", pwNew), field("Confirm new password", pwConf)),
        pwErr,
        el("div", { class: "form-actions" }, pwBtn)
      )
    );
    body.appendChild(pwPanel);

    // Config backup & restore
    const brPanel = el("section", { class: "panel", "aria-labelledby": "br-panel-title" });
    brPanel.appendChild(
      el("div", { class: "panel-head" }, el("div", null, el("h2", { id: "br-panel-title", text: "Config backup & restore" })))
    );
    const brText = el("textarea", { id: "br-json", rows: "4", class: "mono", spellcheck: false });
    const brErr = el("p", { class: "field-error", role: "alert", hidden: true });
    const dlBtn = el("button", {
      type: "button",
      class: "btn",
      text: "Download backup (JSON)",
      onclick: async () => {
        try {
          const data = await api("/api/backup");
          const text = JSON.stringify(data, null, 2);
          brText.value = text;
          const blob = new Blob([text], { type: "application/json" });
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = "rwaf-backup.json";
          a.click();
          URL.revokeObjectURL(url);
        } catch (err) {
          if (err.status !== 401) setFieldError(brErr, err.message || "Failed to export backup.");
        }
      },
    });
    const restoreBtn = el("button", {
      type: "button",
      class: "btn btn-danger-ghost",
      text: "Restore configuration",
      onclick: async () => {
        setFieldError(brErr, "");
        let parsed;
        try {
          parsed = JSON.parse(brText.value);
        } catch (err) {
          setFieldError(brErr, "Invalid JSON backup payload.");
          return;
        }
        const ok = await confirmDialog({
          title: "Restore configuration",
          message: t(
            "Replace current hosts and settings with the pasted backup? Admin account, certificates, and omitted secrets will be preserved."
          ),
          confirmLabel: "Restore configuration",
        });
        if (!ok) return;
        setPending(restoreBtn, true, "Saving…", "Restore configuration");
        try {
          await api("/api/restore", { method: "POST", body: parsed });
          toast("Configuration restored.", "ok");
          navigate("settings");
        } catch (err) {
          if (err.status !== 401) setFieldError(brErr, err.message || "Failed to restore configuration.");
        } finally {
          setPending(restoreBtn, false, "Saving…", "Restore configuration");
        }
      },
    });
    brPanel.appendChild(
      el(
        "div",
        { class: "form-body" },
        el("p", {
          class: "hint",
          text: "Download a sanitized JSON backup (secrets redacted) or restore hosts and settings while preserving existing secrets, admin account, and certificates.",
        }),
        field("Backup JSON payload", brText),
        brErr,
        el("div", { class: "form-actions" }, dlBtn, restoreBtn)
      )
    );
    body.appendChild(brPanel);

    // Admin audit log
    const auditPanel = el("section", { class: "panel", "aria-labelledby": "audit-panel-title" });
    const auditBody = el("div", { class: "panel-body-flush" });
    async function loadAudit() {
      clear(auditBody);
      try {
        const res = await api("/api/audit");
        const entries = res && Array.isArray(res.entries) ? res.entries : [];
        if (!entries.length) {
          auditBody.appendChild(el("div", { class: "empty-state" }, el("p", { class: "muted", text: "No audit entries yet." })));
          return;
        }
        const table = el("table", { class: "data-table" });
        table.appendChild(
          el(
            "thead",
            null,
            el(
              "tr",
              null,
              el("th", { scope: "col", text: "Time" }),
              el("th", { scope: "col", text: "User" }),
              el("th", { scope: "col", text: "Action" }),
              el("th", { scope: "col", text: "Target" }),
              el("th", { scope: "col", text: "Detail" })
            )
          )
        );
        const tbody = el("tbody");
        for (const item of entries.slice(0, 50)) {
          tbody.appendChild(
            el(
              "tr",
              null,
              el("td", { class: "mono", text: formatLogTime(item.timestamp_unix) }),
              el("td", { text: item.username || "—" }),
              el("td", { class: "mono", text: item.action || "—" }),
              el("td", { class: "mono", text: item.target || "—" }),
              el("td", { text: item.detail || "—" })
            )
          );
        }
        table.appendChild(tbody);
        auditBody.appendChild(el("div", { class: "table-wrap" }, table));
      } catch (err) {
        if (err.status !== 401) {
          auditBody.appendChild(el("p", { class: "field-error", text: err.message || t("Failed to load audit log.") }));
        }
      }
    }
    auditPanel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el("div", null, el("h2", { id: "audit-panel-title", text: "Admin audit log" })),
        el("button", { type: "button", class: "btn btn-small", text: "Refresh", onclick: () => void loadAudit() })
      )
    );
    auditPanel.appendChild(auditBody);
    body.appendChild(auditPanel);
    void loadAudit();
  }

  /* ---------- Boot ---------- */

  async function boot() {
    showBoot();
    let setupStatus;
    let session;
    try {
      const results = await Promise.all([
        api("/api/setup/status", { skipAuthRedirect: true }),
        api("/api/session", { skipAuthRedirect: true }),
      ]);
      setupStatus = results[0];
      session = results[1];
    } catch (err) {
      showBootError(err && err.message ? err.message : t("Could not reach the admin API."));
      return;
    }

    if (setupStatus && setupStatus.needs_setup) {
      showAuth("setup");
      return;
    }
    if (session && session.authenticated) {
      adoptSession(session);
      showShell();
      const initialView = window.location.hash.replace(/^#/, "");
      navigate(initialView || "dashboard", { fromHash: Boolean(initialView) });
      return;
    }
    showAuth("login");
  }

  function bindLanguageSelectors() {
    document.querySelectorAll("[data-lang-select]").forEach((select) => {
      select.addEventListener("change", () => setLanguage(select.value));
    });
    syncLanguageSelectors();
  }

  function init() {
    applyStaticI18n();
    bindLanguageSelectors();
    bindAuthForms();
    bindLogout();
    bindNav();

    const bootRetry = document.getElementById("boot-retry");
    if (bootRetry) {
      bootRetry.addEventListener("click", () => {
        boot().catch((err) => showBootError(err && err.message ? err.message : t("Retry failed.")));
      });
    }

    window.addEventListener("unhandledrejection", (event) => {
      const reason = event.reason;
      const message = reason && reason.message ? reason.message : t("Unexpected error.");
      toast(tf("Unexpected error: {message}", { message: message }), "error");
      event.preventDefault();
    });

    boot().catch((err) => {
      showBootError(err && err.message ? err.message : t("Unexpected startup error."));
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
