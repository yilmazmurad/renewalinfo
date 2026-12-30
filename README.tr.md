[English](README.md) | **Türkçe**

# renewalinfo

[RFC 9773](https://www.rfc-editor.org/rfc/rfc9773.html) ACME Renewal Information (ARI) için bağımlılıksız Go kütüphanesi ve CLI.

## ARI nedir ve neden önemlidir

ACME istemcileri yenileme zamanını uzun süre yerel bir kurala göre seçti: cron aralığı, son kullanmadan belirli gün önce veya sertifika ömrünün belirli bir yüzdesi. Bu kurallar CA'nin ömürleri kısaltmasını zorlaştırır ve yenilemeleri aynı saate yığabilir.

ARI, CA'nin her verilmiş sertifika için bir `suggestedWindow` yayınlamasına izin verir. İstemciler bu pencereyi kimlik doğrulamasız bir `renewalInfo` URL'sinden alır ve yenilemeyi pencere içinde yapar. Aynı mekanizma, CA'nin toplu iptal veya yük artışı öncesinde yenilemeleri öne çekmesini sağlar.

Bu konu şu anda önemlidir, çünkü Let's Encrypt çok daha kısa sertifika ömürlerine geçiyor ve iptal olaylarında erken yenilemeyi ARI ile tetikliyor. Go ekosisteminde ARI desteği tam ACME istemcilerinin içinde kalmıştı. Bu paket; izleme araçları, özel ACME istemcileri, Kubernetes operatörleri ve cron betikleri için küçük, yeniden kullanılabilir bir kütüphane sunar. CLI ise bir PEM dosyasını veya canlı bir TLS host'unu inceleyebilir.

## Özellikler

- `x509.Certificate` üzerinden RFC 9773 CertID üretimi
- CertID değerini AKI ve DER seri numarası baytlarına ayırma
- ACME dizininden `renewalInfo` URL'sini keşfetme
- `Retry-After` dahil RenewalInfo nesnesini alma ve doğrulama
- Önerilen pencere içinde düzgün rastgele yenileme zamanı seçme
- CA ARI sunmuyorsa ömür sezgiseline düşerek şimdi yenilenip yenilenmeyeceğine karar verme
- ACME newOrder `replaces` değerini üretme
- CLI: PEM dosyası veya `host:port` için `check`, yalnızca kimlik için `certid`
- Yalnızca standart kütüphane; testler ağa çıkmaz

## Kurulum

Kütüphane:

```bash
go get github.com/yilmazmurad/renewalinfo
```

CLI:

```bash
go install github.com/yilmazmurad/renewalinfo/cmd/renewalinfo@latest
```

Go 1.24 veya üzeri gerekir.

## Kütüphane kullanımı

```go
package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/yilmazmurad/renewalinfo"
)

func check(cert *x509.Certificate) error {
	id, err := renewalinfo.CertID(cert)
	if err != nil {
		return err
	}
	fmt.Println("CertID:", id)

	client := &renewalinfo.Client{}
	ctx := context.Background()
	endpoint, err := client.DiscoverEndpoint(ctx, "https://acme-v02.api.letsencrypt.org/directory")
	if err != nil {
		return err
	}
	info, err := client.Get(ctx, endpoint, cert)
	if err != nil {
		return err
	}

	decision := renewalinfo.Decide(info, cert, time.Now())
	if decision.RenewNow {
		fmt.Println("hemen yenile:", decision.Reason)
		return nil
	}
	fmt.Println("sonraki kontrol:", decision.NextCheck)
	if info.ExplanationURL != "" {
		fmt.Println("açıklama:", info.ExplanationURL)
	}
	return nil
}
```

ACME newOrder `replaces` alanı aynı kimliktir:

```go
replaces, err := renewalinfo.ReplacesField(cert)
```

Dizinde `renewalInfo` yoksa `DiscoverEndpoint`, `ErrNotSupported` döner. Bu durumda `Fallback` kullanın:

```go
decision := renewalinfo.Fallback(cert, time.Now())
```

## CLI kullanımı

```bash
# PEM dosyasını incele (önce leaf; issuer isteğe bağlı)
renewalinfo check cert.pem

# Canlı TLS host'unu incele
renewalinfo check example.com:443

# Başka bir ACME dizini kullan ve JSON yazdır
renewalinfo check --directory https://acme-staging-v02.api.letsencrypt.org/directory --json cert.pem

# Yalnızca CertID yazdır
renewalinfo certid cert.pem
```

Varsayılan dizin: `https://acme-v02.api.letsencrypt.org/directory`.

`check`; CertID, önerilen pencereyi yerel saat ve UTC olarak, açıklama URL'sini ve önerilen eylemi yazdırır.

Çıkış kodları:

| Kod | Anlam |
| --- | --- |
| 0 | Henüz yenileme gerekmiyor |
| 1 | Şimdi yenile |
| 2 | Hata |

Canlı TLS kontrolleri sunulan leaf sertifikayı okur. CLI güvenilir bir zincir istemez; süresi dolmuş veya adı uyuşmayan bir host yine incelenebilir.

## Tasarım notları

### CertID

RFC 9773 §4.1 tanımı:

```
base64url(AKI keyIdentifier) || "." || base64url(DER serial bytes)
```

`=` dolgusu atılır. Seri numarası, yüksek bit set ise baştaki `0x00` dahil DER INTEGER değeridir. RFC örnek sertifikası şu değeri üretir:

```
aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE
```

Authority Key Identifier yoksa `CertID` hata döner.

### Retry-After sınırlama

`Client.Get`, `Retry-After` değerini saniye veya HTTP-date olarak kabul eder. RFC 9773 §4.3.2 doğrultusunda bir dakikanın altındaki değerler bir dakika, bir günün üstündeki değerler bir gün olur. Eksik veya geçersiz başlık, RFC §4.3.3 uzun süreli hata varsayılanı olan altı saate çekilir.

### Yenileme kararı

`Decide`, RFC 9773 §4.2'nin cron dostu bir yorumunu uygular:

- Önerilen pencerenin başlangıcı geçtiyse veya pencere tamamen geçmişteyse hemen yenile.
- Aksi halde pencerede düzgün rastgele bir zaman seç ve sonraki kontrolü bu zaman ile `now + Retry-After` değerinin erken olanına ayarla.

`Window.RenewalTime`, tohumlanmış bir `*rand.Rand` verildiğinde belirlidir.

### Yedek sezgisel

CA ARI yayınlamıyorsa:

- Ömür 10 günden uzunsa: geçerliliğin üçte ikisinde yenile
- Ömür 10 gün veya daha kısaysa: geçerliliğin yarısında yenile

Süresi dolmuş sertifikalar hemen yenilenir.

## Test

```bash
gofmt -l .
go vet ./...
go test -race -coverprofile=coverage.out ./...
go tool cover -func=coverage.out
```

Testler sertifikaları `crypto/x509` ile üretir ve `httptest` sahte CA kullanır. RFC CertID vektörü, yüksek bitli seri numaraları, eksik AKI, `Retry-After` çeşitleri, 404 problem belgeleri ve bozuk JSON kapsanır.

## Lisans

MIT. Ayrıntılar için [LICENSE](LICENSE).
