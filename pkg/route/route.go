package route

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// RouteEntry представляет одну запись в таблице маршрутизации
type RouteEntry struct {
	Iface       string // Интерфейс (eth0, wlan0 и т.д.)
	Destination net.IP // IP адрес назначения
	Gateway     net.IP // Шлюз
	Flags       uint32 // Флаги маршрута
	RefCnt      int    // Счетчик ссылок
	Use         int    // Количество использований
	Metric      int    // Метрика
	Mask        net.IP // Маска сети
	MTU         int    // MTU
	Window      int    // TCP Window
	IRTT        int    // Initial RTT
}

// RouteTable представляет таблицу маршрутизации
type RouteTable struct {
	Entries []RouteEntry
}

// ParseProcNetRoute парсит /proc/net/route
func ParseProcNetRoute() ([]RouteEntry, error) {
	file, err := os.Open("/proc/net/route")
	if err != nil {
		return nil, fmt.Errorf("failed to open /proc/net/route: %w", err)
	}
	defer file.Close()

	var entries []RouteEntry
	scanner := bufio.NewScanner(file)

	// Пропускаем заголовок
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		if lineNum == 1 {
			// Первая строка - заголовок
			continue
		}

		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}

		entry, err := parseRouteLine(line)
		if err != nil {
			return nil, fmt.Errorf("error parsing line %d: %w", lineNum, err)
		}

		entries = append(entries, entry)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading /proc/net/route: %w", err)
	}

	return entries, nil
}

// parseRouteLine парсит одну строку из /proc/net/route
func parseRouteLine(line string) (RouteEntry, error) {
	fields := strings.Fields(line)
	if len(fields) < 11 {
		return RouteEntry{}, fmt.Errorf("invalid line format: expected at least 11 fields, got %d", len(fields))
	}

	entry := RouteEntry{
		Iface: fields[0],
	}

	// Парсим IP адреса (в hex, little-endian)
	destIP, err := parseHexIP(fields[1])
	if err != nil {
		return RouteEntry{}, fmt.Errorf("invalid destination IP: %w", err)
	}
	entry.Destination = destIP

	gatewayIP, err := parseHexIP(fields[2])
	if err != nil {
		return RouteEntry{}, fmt.Errorf("invalid gateway IP: %w", err)
	}
	entry.Gateway = gatewayIP

	// Флаги (hex)
	flags, err := strconv.ParseUint(fields[3], 16, 32)
	if err != nil {
		return RouteEntry{}, fmt.Errorf("invalid flags: %w", err)
	}
	entry.Flags = uint32(flags)

	// Остальные поля
	entry.RefCnt, _ = strconv.Atoi(fields[4])
	entry.Use, _ = strconv.Atoi(fields[5])
	entry.Metric, _ = strconv.Atoi(fields[6])

	// Маска (в hex)
	maskIP, err := parseHexIP(fields[7])
	if err != nil {
		return RouteEntry{}, fmt.Errorf("invalid mask: %w", err)
	}
	entry.Mask = maskIP

	entry.MTU, _ = strconv.Atoi(fields[8])
	entry.Window, _ = strconv.Atoi(fields[9])
	entry.IRTT, _ = strconv.Atoi(fields[10])

	return entry, nil
}

// parseHexIP конвертирует hex строку (little-endian) в net.IP
func parseHexIP(hexStr string) (net.IP, error) {
	// Удаляем префикс 0x если есть
	hexStr = strings.TrimPrefix(hexStr, "0x")

	// Должно быть 8 символов для IPv4
	if len(hexStr) != 8 {
		return nil, fmt.Errorf("invalid hex IP length: %s", hexStr)
	}

	// Конвертируем hex в uint32 (little-endian)
	ipInt, err := strconv.ParseUint(hexStr, 16, 32)
	if err != nil {
		return nil, err
	}

	// Конвертируем в big-endian для net.IP
	ip := make(net.IP, 4)
	ip[0] = byte(ipInt & 0xFF)
	ip[1] = byte((ipInt >> 8) & 0xFF)
	ip[2] = byte((ipInt >> 16) & 0xFF)
	ip[3] = byte((ipInt >> 24) & 0xFF)

	return ip, nil
}

// RouteFlags представляет флаги маршрута
type RouteFlags struct {
	Up        bool // Маршрут активен
	Gateway   bool // Использовать шлюз
	Host      bool // Хост (не сеть)
	Reinstate bool // Динамический маршрут
	Dynamic   bool // Создан динамически
	Modified  bool // Изменен
	Mask      bool // Маска сети
}

// ParseFlags разбирает флаги маршрута
func ParseFlags(flags uint32) RouteFlags {
	return RouteFlags{
		Up:        (flags & 0x0001) != 0, // RTF_UP
		Gateway:   (flags & 0x0002) != 0, // RTF_GATEWAY
		Host:      (flags & 0x0004) != 0, // RTF_HOST
		Reinstate: (flags & 0x0008) != 0, // RTF_REINSTATE
		Dynamic:   (flags & 0x0010) != 0, // RTF_DYNAMIC
		Modified:  (flags & 0x0020) != 0, // RTF_MODIFIED
		Mask:      (flags & 0x0040) != 0, // RTF_MTU
	}
}

// FlagsToString возвращает строковое представление флагов
func FlagsToString(flags uint32) string {
	var result []string
	f := ParseFlags(flags)

	if f.Up {
		result = append(result, "UP")
	}
	if f.Gateway {
		result = append(result, "GATEWAY")
	}
	if f.Host {
		result = append(result, "HOST")
	}
	if f.Reinstate {
		result = append(result, "REINSTATE")
	}
	if f.Dynamic {
		result = append(result, "DYNAMIC")
	}
	if f.Modified {
		result = append(result, "MODIFIED")
	}
	if f.Mask {
		result = append(result, "MASK")
	}

	return strings.Join(result, ",")
}

// RouteFilter функция для фильтрации маршрутов
type RouteFilter func(RouteEntry) bool

// FilterRoutes фильтрует маршруты по условию
func FilterRoutes(entries []RouteEntry, filter RouteFilter) []RouteEntry {
	var result []RouteEntry
	for _, entry := range entries {
		if filter(entry) {
			result = append(result, entry)
		}
	}
	return result
}

// Примеры фильтров
func DefaultRouteFilter(entry RouteEntry) bool {
	// Маршрут по умолчанию (0.0.0.0)
	return entry.Destination.Equal(net.IPv4zero)
}

func InterfaceFilter(iface string) RouteFilter {
	return func(entry RouteEntry) bool {
		return entry.Iface == iface
	}
}

func GatewayRouteFilter(entry RouteEntry) bool {
	flags := ParseFlags(entry.Flags)
	return flags.Gateway && !entry.Gateway.Equal(net.IPv4zero)
}

func DestinationWithMask(entry RouteEntry) string {
	return fmt.Sprintf("%s/%s", entry.Destination, entry.Mask)
}

func DestinationWithBits(entry RouteEntry) string {
	ones, bits := net.IPMask(entry.Mask.To4()).Size()
	if bits != 32 {
		ones = 32
	}
	return fmt.Sprintf("%s/%d", entry.Destination, ones)
}
