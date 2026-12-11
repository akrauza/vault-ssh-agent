package tokenstore

// The login Keychain is driven through Security.framework's SecItem API,
// loaded at runtime with purego so the binary still builds with CGO_ENABLED=0.
// Items created this way get an ACL trusting only the creating binary, so
// other processes (including /usr/bin/security) trigger a Keychain prompt.

import (
	"fmt"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

const (
	errSecSuccess               = 0
	errSecUserCanceled          = -128
	errSecAuthFailed            = -25293
	errSecDuplicateItem         = -25299
	errSecItemNotFound          = -25300
	errSecInteractionNotAllowed = -25308

	kCFStringEncodingUTF8 = 0x08000100
)

type keychain struct{ account string }

// New returns the login Keychain store for account.
func New(account string) (Store, error) {
	if err := loadSecurity(); err != nil {
		return nil, err
	}
	return &keychain{account: account}, nil
}

func (k *keychain) Name() string { return "macOS Keychain (login)" }

func (k *keychain) Get() (string, error) {
	q := k.query(map[uintptr]uintptr{
		sym.kSecReturnData: sym.kCFBooleanTrue,
		sym.kSecMatchLimit: sym.kSecMatchLimitOne,
	})
	defer cf.CFRelease(q)

	var result uintptr
	if st := sec.SecItemCopyMatching(q, &result); st != errSecSuccess {
		return "", statusErr("reading token", st)
	}
	defer cf.CFRelease(result)

	n := cf.CFDataGetLength(result)
	if n == 0 {
		return "", ErrNotFound
	}
	return string(unsafe.Slice(cf.CFDataGetBytePtr(result), n)), nil
}

func (k *keychain) Set(token string) error {
	data := cfData([]byte(token))
	defer cf.CFRelease(data)

	q := k.query(nil)
	defer cf.CFRelease(q)
	upd := cfDict(map[uintptr]uintptr{sym.kSecValueData: data})
	defer cf.CFRelease(upd)

	st := sec.SecItemUpdate(q, upd)
	if st == errSecItemNotFound {
		label := cfString("Vault token (Vault SSH Agent)")
		defer cf.CFRelease(label)
		add := k.query(map[uintptr]uintptr{
			sym.kSecValueData: data,
			sym.kSecAttrLabel: label,
		})
		defer cf.CFRelease(add)
		st = sec.SecItemAdd(add, nil)
	}
	if st != errSecSuccess {
		return statusErr("storing token", st)
	}
	return nil
}

func (k *keychain) Delete() error {
	q := k.query(nil)
	defer cf.CFRelease(q)
	if st := sec.SecItemDelete(q); st != errSecSuccess {
		return statusErr("deleting token", st)
	}
	return nil
}

// query builds a generic-password dictionary for this item plus extra keys.
// The caller releases the result; strings created here are owned by it.
func (k *keychain) query(extra map[uintptr]uintptr) uintptr {
	svc := cfString(Service)
	defer cf.CFRelease(svc)
	acct := cfString(k.account)
	defer cf.CFRelease(acct)

	m := map[uintptr]uintptr{
		sym.kSecClass:       sym.kSecClassGenericPassword,
		sym.kSecAttrService: svc,
		sym.kSecAttrAccount: acct,
	}
	for key, v := range extra {
		m[key] = v
	}
	return cfDict(m)
}

func statusErr(op string, st int32) error {
	switch st {
	case errSecItemNotFound:
		return ErrNotFound
	case errSecUserCanceled, errSecAuthFailed:
		return fmt.Errorf("%s: Keychain access denied (OSStatus %d)", op, st)
	case errSecInteractionNotAllowed:
		return fmt.Errorf("%s: Keychain is locked and cannot prompt (OSStatus %d)", op, st)
	case errSecDuplicateItem:
		return fmt.Errorf("%s: duplicate Keychain item (OSStatus %d)", op, st)
	}
	return fmt.Errorf("%s: Keychain error (OSStatus %d)", op, st)
}

// --- Security.framework / CoreFoundation bindings ---

var (
	loadOnce sync.Once
	loadErr  error

	cf struct {
		CFRelease               func(uintptr)
		CFStringCreateWithBytes func(alloc uintptr, b *byte, n int, enc uint32, ext bool) uintptr
		CFDataCreate            func(alloc uintptr, b *byte, n int) uintptr
		CFDataGetBytePtr        func(uintptr) *byte
		CFDataGetLength         func(uintptr) int
		CFDictionaryCreate      func(alloc uintptr, keys, values *uintptr, n int, kcb, vcb uintptr) uintptr
	}
	sec struct {
		SecItemAdd          func(attrs uintptr, result *uintptr) int32
		SecItemCopyMatching func(query uintptr, result *uintptr) int32
		SecItemUpdate       func(query, attrs uintptr) int32
		SecItemDelete       func(query uintptr) int32
	}
	sym struct {
		kCFBooleanTrue                  uintptr
		kCFTypeDictionaryKeyCallBacks   uintptr // address of the struct, not a value
		kCFTypeDictionaryValueCallBacks uintptr
		kSecClass                       uintptr
		kSecClassGenericPassword        uintptr
		kSecAttrService                 uintptr
		kSecAttrAccount                 uintptr
		kSecAttrLabel                   uintptr
		kSecValueData                   uintptr
		kSecReturnData                  uintptr
		kSecMatchLimit                  uintptr
		kSecMatchLimitOne               uintptr
	}
)

func loadSecurity() error {
	loadOnce.Do(func() {
		cfLib, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
		if err != nil {
			loadErr = fmt.Errorf("loading CoreFoundation: %w", err)
			return
		}
		secLib, err := purego.Dlopen("/System/Library/Frameworks/Security.framework/Security", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
		if err != nil {
			loadErr = fmt.Errorf("loading Security: %w", err)
			return
		}

		purego.RegisterLibFunc(&cf.CFRelease, cfLib, "CFRelease")
		purego.RegisterLibFunc(&cf.CFStringCreateWithBytes, cfLib, "CFStringCreateWithBytes")
		purego.RegisterLibFunc(&cf.CFDataCreate, cfLib, "CFDataCreate")
		purego.RegisterLibFunc(&cf.CFDataGetBytePtr, cfLib, "CFDataGetBytePtr")
		purego.RegisterLibFunc(&cf.CFDataGetLength, cfLib, "CFDataGetLength")
		purego.RegisterLibFunc(&cf.CFDictionaryCreate, cfLib, "CFDictionaryCreate")
		purego.RegisterLibFunc(&sec.SecItemAdd, secLib, "SecItemAdd")
		purego.RegisterLibFunc(&sec.SecItemCopyMatching, secLib, "SecItemCopyMatching")
		purego.RegisterLibFunc(&sec.SecItemUpdate, secLib, "SecItemUpdate")
		purego.RegisterLibFunc(&sec.SecItemDelete, secLib, "SecItemDelete")

		addr := func(lib uintptr, name string) uintptr {
			a, err := purego.Dlsym(lib, name)
			if err != nil && loadErr == nil {
				loadErr = fmt.Errorf("resolving %s: %w", name, err)
			}
			return a
		}
		// Exported CFTypeRef constants are pointer-sized globals; read their
		// value (via &a so vet doesn't flag the uintptr→Pointer conversion).
		val := func(lib uintptr, name string) uintptr {
			a := addr(lib, name)
			if a == 0 {
				return 0
			}
			return **(**uintptr)(unsafe.Pointer(&a))
		}

		sym.kCFBooleanTrue = val(cfLib, "kCFBooleanTrue")
		sym.kCFTypeDictionaryKeyCallBacks = addr(cfLib, "kCFTypeDictionaryKeyCallBacks")
		sym.kCFTypeDictionaryValueCallBacks = addr(cfLib, "kCFTypeDictionaryValueCallBacks")
		sym.kSecClass = val(secLib, "kSecClass")
		sym.kSecClassGenericPassword = val(secLib, "kSecClassGenericPassword")
		sym.kSecAttrService = val(secLib, "kSecAttrService")
		sym.kSecAttrAccount = val(secLib, "kSecAttrAccount")
		sym.kSecAttrLabel = val(secLib, "kSecAttrLabel")
		sym.kSecValueData = val(secLib, "kSecValueData")
		sym.kSecReturnData = val(secLib, "kSecReturnData")
		sym.kSecMatchLimit = val(secLib, "kSecMatchLimit")
		sym.kSecMatchLimitOne = val(secLib, "kSecMatchLimitOne")
	})
	return loadErr
}

func cfString(s string) uintptr {
	b := []byte(s)
	var p *byte
	if len(b) > 0 {
		p = &b[0]
	}
	return cf.CFStringCreateWithBytes(0, p, len(b), kCFStringEncodingUTF8, false)
}

func cfData(b []byte) uintptr {
	var p *byte
	if len(b) > 0 {
		p = &b[0]
	}
	return cf.CFDataCreate(0, p, len(b))
}

// cfDict creates a CFDictionary; it retains its keys and values.
func cfDict(m map[uintptr]uintptr) uintptr {
	keys := make([]uintptr, 0, len(m))
	vals := make([]uintptr, 0, len(m))
	for k, v := range m {
		keys = append(keys, k)
		vals = append(vals, v)
	}
	return cf.CFDictionaryCreate(0, &keys[0], &vals[0], len(keys),
		sym.kCFTypeDictionaryKeyCallBacks, sym.kCFTypeDictionaryValueCallBacks)
}
