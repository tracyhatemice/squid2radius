package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
)

const version = "3.0.0"

type Config struct {
	LogfilePath      string
	RadiusServer     string
	RadiusSecret     string
	SeekTime         int
	RadiusAcctPort   string
	RadiusNASID      string
	SquidPath        string
	ExcludePattern   string
	DryRun           bool
	Rotation         bool
	excludeRegex     *regexp.Regexp
}

type UserStats struct {
	BytesByIP    map[string]int64
	SessionByIP  map[string]int64
}

func main() {
	config := parseArgs()

	if config.ExcludePattern != "" {
		var err error
		config.excludeRegex, err = regexp.Compile(config.ExcludePattern)
		if err != nil {
			log.Fatalf("Invalid exclude pattern: %v", err)
		}
	}

	fmt.Print("Analyzing.")
	userStats := analyzeLog(config)
	fmt.Println()

	if config.DryRun {
		fmt.Println("Dry run...")
	} else {
		fmt.Println("Sending...")
	}

	if config.ExcludePattern != "" {
		fmt.Println("Exclusion check has been enabled.")
	}

	failedUsers := sendToRadius(config, userStats)

	if config.Rotation {
		fmt.Println("\nRotating squid log...")
		rotateSquidLog(config.SquidPath)
	}

	if len(failedUsers) > 0 {
		fmt.Println("\nUnable to send stats for the following user(s):")
		for _, fu := range failedUsers {
			fmt.Printf("  %s (%s)\n", fu.Username, fu.Error)
		}
		os.Exit(1)
	}
}

func parseArgs() *Config {
	config := &Config{}

	flag.StringVar(&config.LogfilePath, "logfile-path", "/var/log/squid/access.log", "logfile to analyze")
	flag.StringVar(&config.RadiusServer, "radius-server", "", "RADIUS server address (required)")
	flag.StringVar(&config.RadiusSecret, "radius-secret", "", "RADIUS shared secret (required)")
	flag.IntVar(&config.SeekTime, "seek-time", 60, "time to seek in the log file, in minutes")
	flag.StringVar(&config.RadiusAcctPort, "radius-acct-port", "1813", "RADIUS accounting port")
	flag.StringVar(&config.RadiusNASID, "radius-nasid", "squid", "RADIUS NAS Identifier")
	flag.StringVar(&config.SquidPath, "squid-path", "/usr/sbin/squid", "path to squid binary")
	flag.StringVar(&config.ExcludePattern, "exclude-pattern", "", "do not send to server if username contains this regexp")
	flag.BoolVar(&config.DryRun, "dry-run", false, "run locally only and never contact the server")
	flag.BoolVar(&config.Rotation, "rotation", false, "rotate squid log files")

	versionFlag := flag.Bool("version", false, "print version and exit")

	flag.Parse()

	if *versionFlag {
		fmt.Printf("squid2radius %s\n", version)
		os.Exit(0)
	}

	// Get positional arguments
	args := flag.Args()
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "Error: radius_server and radius_secret are required")
		fmt.Fprintln(os.Stderr, "\nUsage: squid2radius [options] radius_server radius_secret")
		flag.PrintDefaults()
		os.Exit(1)
	}

	config.RadiusServer = args[0]
	config.RadiusSecret = args[1]

	return config
}

func analyzeLog(config *Config) map[string]*UserStats {
	file, err := os.Open(config.LogfilePath)
	if err != nil {
		log.Fatalf("Failed to open log file: %v", err)
	}
	defer file.Close()

	userStats := make(map[string]*UserStats)
	scanner := bufio.NewScanner(file)

	cutoffTime := time.Now().Add(-time.Duration(config.SeekTime) * time.Minute)
	lineCount := 0

	for scanner.Scan() {
		line := scanner.Text()
		lineCount++

		if lineCount%10000 == 0 {
			fmt.Print(".")
		}

		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}

		// Parse squid log format
		// http://wiki.squid-cache.org/Features/LogFormat
		logTime := fields[0]
		elapsed := fields[1]
		logIP := fields[2]
		codeStatus := fields[3]
		numBytes := fields[4]
		rfc931 := fields[7] // username

		// Parse timestamp
		timestamp, err := strconv.ParseFloat(logTime, 64)
		if err != nil {
			continue
		}

		logTimestamp := time.Unix(int64(timestamp), 0)

		// Check if entry is within time range
		if logTimestamp.Before(cutoffTime) {
			continue
		}

		// Skip unauthorized users
		if rfc931 == "-" {
			continue
		}

		// Skip 407 (wrong username/password)
		statusParts := strings.Split(codeStatus, "/")
		if len(statusParts) > 1 && statusParts[1] == "407" {
			continue
		}

		// Parse bytes and elapsed time
		bytes, err := strconv.ParseInt(numBytes, 10, 64)
		if err != nil {
			continue
		}

		elapsedMs, err := strconv.ParseInt(elapsed, 10, 64)
		if err != nil {
			continue
		}

		// Initialize user stats if needed
		if userStats[rfc931] == nil {
			userStats[rfc931] = &UserStats{
				BytesByIP:   make(map[string]int64),
				SessionByIP: make(map[string]int64),
			}
		}

		userStats[rfc931].BytesByIP[logIP] += bytes
		userStats[rfc931].SessionByIP[logIP] += elapsedMs
	}

	if err := scanner.Err(); err != nil {
		log.Fatalf("Error reading log file: %v", err)
	}

	return userStats
}

type FailedUser struct {
	Username string
	Error    string
}

func sendToRadius(config *Config, userStats map[string]*UserStats) []FailedUser {
	var failedUsers []FailedUser

	for username, stats := range userStats {
		fmt.Printf("\t%s\n", username)

		for ip, bytes := range stats.BytesByIP {
			fmt.Printf("\t\t%s\t%s\t", ip, formatBytes(bytes))

			sessionTimeMs := stats.SessionByIP[ip]
			sessionTimeSec := int(sessionTimeMs / 1000)

			// Cap session time at 3600 seconds
			cappedSessionTime := sessionTimeSec
			if cappedSessionTime > 3600 {
				cappedSessionTime = 3600
			}

			fmt.Printf("%d(%d)", cappedSessionTime, sessionTimeSec)

			if config.DryRun {
				fmt.Println()
				continue
			}

			// Check exclusion pattern
			if config.excludeRegex != nil && config.excludeRegex.MatchString(username) {
				fmt.Println("...skipped!")
				continue
			}

			// Send RADIUS accounting packets
			sessionID := fmt.Sprintf("%d", time.Now().Unix())
			err := sendRadiusAccounting(config, username, ip, sessionID, bytes, cappedSessionTime)
			if err != nil {
				failedUsers = append(failedUsers, FailedUser{
					Username: username,
					Error:    err.Error(),
				})
				fmt.Println("FAILED!")
				continue
			}

			fmt.Println()
		}

		fmt.Println("\t---------------------------")
	}

	return failedUsers
}

func sendRadiusAccounting(config *Config, username, ip, sessionID string, bytes int64, sessionTime int) error {
	// Get local IP that routes to RADIUS server
	calledStationIP, err := getCalledStationIP(config.RadiusServer)
	if err != nil {
		return fmt.Errorf("failed to get called station IP: %w", err)
	}

	serverAddr := net.JoinHostPort(config.RadiusServer, config.RadiusAcctPort)

	// Send Accounting-Start
	fmt.Print(".")
	packet := radius.New(radius.CodeAccountingRequest, []byte(config.RadiusSecret))

	rfc2865.UserName_SetString(packet, username)
	rfc2866.AcctSessionID_SetString(packet, sessionID)
	rfc2866.AcctStatusType_Set(packet, rfc2866.AcctStatusType_Value_Start)
	rfc2865.NASIdentifier_SetString(packet, config.RadiusNASID)
	rfc2865.CallingStationID_SetString(packet, ip)
	rfc2865.CalledStationID_SetString(packet, calledStationIP)
	// Connect-Info is not in standard radius packages, so we'll skip it for now
	// Or we can add it as a vendor-specific attribute if needed

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err = radius.Exchange(ctx, packet, serverAddr)
	if err != nil {
		return fmt.Errorf("failed to send Accounting-Start: %w", err)
	}

	// Send Accounting-Stop
	fmt.Print(".")
	packet = radius.New(radius.CodeAccountingRequest, []byte(config.RadiusSecret))

	rfc2865.UserName_SetString(packet, username)
	rfc2866.AcctSessionID_SetString(packet, sessionID)
	rfc2866.AcctStatusType_Set(packet, rfc2866.AcctStatusType_Value_Stop)
	rfc2865.NASIdentifier_SetString(packet, config.RadiusNASID)
	rfc2865.CallingStationID_SetString(packet, ip)
	rfc2865.CalledStationID_SetString(packet, calledStationIP)
	rfc2866.AcctOutputOctets_Set(packet, rfc2866.AcctOutputOctets(bytes))
	rfc2866.AcctSessionTime_Set(packet, rfc2866.AcctSessionTime(sessionTime))
	rfc2866.AcctTerminateCause_Set(packet, rfc2866.AcctTerminateCause_Value_UserRequest)

	ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err = radius.Exchange(ctx, packet, serverAddr)
	if err != nil {
		return fmt.Errorf("failed to send Accounting-Stop: %w", err)
	}

	fmt.Print(".")
	return nil
}

func getCalledStationIP(destIP string) (string, error) {
	// Create a UDP connection to determine the local IP
	conn, err := net.Dial("udp", net.JoinHostPort(destIP, "80"))
	if err != nil {
		return "", err
	}
	defer conn.Close()

	localAddr := conn.LocalAddr().(*net.UDPAddr)
	return localAddr.IP.String(), nil
}

func formatBytes(bytes int64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%d B", bytes)
	}

	div, exp := int64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}

	units := []string{"KB", "MB", "GB", "TB", "PB", "EB"}
	return fmt.Sprintf("%.1f %s", float64(bytes)/float64(div), units[exp])
}

func rotateSquidLog(squidPath string) {
	cmd := exec.Command(squidPath, "-k", "rotate")
	if err := cmd.Run(); err != nil {
		log.Printf("Warning: Failed to rotate squid log: %v", err)
	}
}
