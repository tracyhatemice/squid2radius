squid2radius (Go version)
===========================

squid2radius analyzes entries generated in the past 60 minutes (via `--seek-time` argument) in your squid `access.log` file, and reports usage information to a RADIUS server using `Accounting-Request` as defined in RFC 2866.

This is a complete rewrite of the original Python version in Go for better performance and easier deployment.

Installation
------------

### Prerequisites

- Go 1.24 or later
- Access to squid access.log file

### Clone Git repo

```bash
git clone https://github.com/tracyhatemice/squid2radius.git
cd squid2radius
```

### Build the binary

```bash
go build -o squid2radius .
```

The compiled binary `squid2radius` will be created in the current directory.

### Setup cronjob

Set up a cronjob that runs every hour. **Need necessary permission to read squid access log.**

```bash
0 * * * * /home/user/squid2radius/squid2radius localhost testing123 > /dev/null 2>&1
```

Usage
-----

```
Usage: squid2radius [options] radius_server radius_secret

Options:
  -logfile-path string
        logfile to analyze (default "/var/log/squid/access.log")
  -seek-time int
        time to seek in the log file, in minutes (default 60)
  -radius-acct-port string
        RADIUS accounting port (default "1813")
  -radius-nasid string
        RADIUS NAS Identifier (default "squid")
  -squid-path string
        path to squid binary (default "/usr/sbin/squid")
  -exclude-pattern string
        do not send to server if username contains this regexp
  -dry-run
        run locally only and never contact the server
  -rotation
        rotate squid log files
  -version
        print version and exit
```

### Basic Example

For instance, run like this if you have access log file at `/var/log/squid/access.log`, RADIUS server running at `localhost` with secret set to `testing123`:

```bash
sudo ./squid2radius localhost testing123
```

It is certainly a good idea to make a cron job for this.

You should also read [SquidFaq/SquidLogs](http://wiki.squid-cache.org/SquidFaq/SquidLogs#access.log) to make sure your log files are in reasonable sizes.

### --exclude-pattern

If for some reason you need to prevent usage information of certain user from being sent to the RADIUS server, there is an argument for that! Use `--exclude-pattern="(girl|boy)friend"` and squid2radius won't send usage of either your `girlfriend` or `boyfriend` to the RADIUS server.

```bash
sudo ./squid2radius --exclude-pattern="(girl|boy)friend" localhost testing123
```

### --dry-run

If the script is called with this argument, no data will be sent to the server.

```bash
sudo ./squid2radius --dry-run localhost testing123
```

### --seek-time

The script will read the squid access log file (using `--logfile-path` argument, defaults to `/var/log/squid/access.log`), filter the entries based on the specified time range (`--seek-time`), and then send the accounting data to the RADIUS server. Could be handy in combination with hourly cronjob.

```bash
sudo ./squid2radius --seek-time=120 localhost testing123
```

### --rotation

Generally, rotating squid access log is not required as the script will only process the log entries within the specified time range (using `--seek-time` argument, defaults to 60, meaning read logs generated in the past 60 minutes.)

If needed, you can add `--rotation` argument, so that squid2radius will call `squid -k rotate` to make squid rotate access log right after done counting usage data. This may help to ensure usage data accuracy by not counting any log lines more than once next time you run it.

```bash
sudo ./squid2radius --rotation localhost testing123
```

Advantages of Go Version
-------------------------

- **No dependencies**: Single binary with no external dependencies to install
- **Better performance**: Faster execution and lower memory usage
- **Easy deployment**: Just copy the binary, no need for Python or pip
- **Cross-platform**: Can be compiled for any platform Go supports

Building for Different Platforms
---------------------------------

You can cross-compile for different platforms:

```bash
# Linux
GOOS=linux GOARCH=amd64 go build -o squid2radius-linux-amd64

# macOS
GOOS=darwin GOARCH=amd64 go build -o squid2radius-darwin-amd64

# Windows
GOOS=windows GOARCH=amd64 go build -o squid2radius-windows-amd64.exe
```

Note
----

The script assumes that you are using the default [Squid native access.log format](http://wiki.squid-cache.org/Features/LogFormat#squid) on first ten columns of your log file. If you need custom columns, add them after the default ones.

Changelog
---------

### v3.0 (Go rewrite)

- Complete rewrite in Go for better performance
- Single binary deployment with no external dependencies
- Improved error handling and logging
- Native RADIUS client implementation
- Backward compatible with Python version's command-line arguments

### v2.0 (Python)

#### New behaviour

* add `Calling-Station-ID` attribute to the accounting data.
* add `--seek-time` argument, defaults to 60 minutes, which is helpful if the cronjob is set to run every hour. See usage.
* replace `--no-rotation` arguement with `--rotation` arguement, and defaults not to rotate squid access log.
* set `--logfile-path` to optional, defaults to `/var/log/squid/access.log`

### v1.0 (Python)

#### New dependency `hurry.filesize`

Note that an dependency `hurry.filesize` is required since Version 1.0. Run
`sudo pip2 install hurry.filesize` to install it.

Author, Copyright
-----------------

squid2radius was originally written by [jiehanzheng](https://github.com/jiehanzheng/squid2radius) and updated for python3 compatibility among other minor changes by [tracyhatemice](https://github.com/tracyhatemice/squid2radius).

Go version rewritten by [Claude](https://claude.ai) for better performance and easier deployment.

Copyright and license information can be found in the LICENSE file.
