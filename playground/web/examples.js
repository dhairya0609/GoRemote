// Example programs. `kind` controls the badge in the menu.
export const examples = [
  {
    name: "hello.go",
    title: "Hello, world",
    kind: "runs",
    code: `package main

import (
	"fmt"
	"time"
)

func main() {
	fmt.Println("Hello from GoRemote!")
	fmt.Println("Server time:", time.Now().UTC().Format(time.RFC1123))
}
`,
  },
  {
    name: "worker-pool.go",
    title: "Worker pool with goroutines",
    kind: "runs",
    code: `package main

import (
	"fmt"
	"sync"
	"time"
)

// Five jobs, three workers: each worker pulls jobs from a channel
// until it is closed, and a WaitGroup waits for all of them.
func main() {
	jobs := make(chan int)
	results := make(chan string)
	var wg sync.WaitGroup

	for w := 1; w <= 3; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range jobs {
				time.Sleep(50 * time.Millisecond) // pretend to work
				results <- fmt.Sprintf("worker %d finished job %d", id, j)
			}
		}(w)
	}

	go func() {
		for j := 1; j <= 5; j++ {
			jobs <- j
		}
		close(jobs)
	}()

	go func() {
		wg.Wait()
		close(results)
	}()

	for r := range results {
		fmt.Println(r)
	}
}
`,
  },
  {
    name: "primes.go",
    title: "Sieve of Eratosthenes",
    kind: "runs",
    code: `package main

import (
	"fmt"
	"time"
)

func main() {
	const n = 5_000_000
	start := time.Now()

	composite := make([]bool, n+1)
	count := 0
	for i := 2; i <= n; i++ {
		if composite[i] {
			continue
		}
		count++
		for j := i * i; j <= n; j += i {
			composite[j] = true
		}
	}

	fmt.Printf("%d primes below %d, found in %v\\n", count, n, time.Since(start).Round(time.Millisecond))
}
`,
  },
  {
    name: "json.go",
    title: "Encode and decode JSON",
    kind: "runs",
    code: `package main

import (
	"encoding/json"
	"fmt"
)

type Lift struct {
	Athlete string  \`json:"athlete"\`
	Kg      float64 \`json:"kg"\`
	Clean   bool    \`json:"clean"\`
}

func main() {
	in := \`[{"athlete":"A","kg":92.5,"clean":true},{"athlete":"B","kg":88,"clean":false}]\`

	var lifts []Lift
	if err := json.Unmarshal([]byte(in), &lifts); err != nil {
		fmt.Println("bad JSON:", err)
		return
	}
	best := lifts[0]
	for _, l := range lifts {
		if l.Clean && l.Kg > best.Kg {
			best = l
		}
	}
	out, _ := json.MarshalIndent(best, "", "  ")
	fmt.Println("Best clean lift:")
	fmt.Println(string(out))
}
`,
  },
  {
    name: "shell.go",
    title: "Run a shell command",
    kind: "blocked",
    code: `package main

import (
	"fmt"
	"os/exec"
)

// The safety check rejects this before it is compiled:
// os/exec can start any program on the server.
func main() {
	out, err := exec.Command("sh", "-c", "whoami; ls /").Output()
	fmt.Println(string(out), err)
}
`,
  },
  {
    name: "read-files.go",
    title: "Read the server's files",
    kind: "blocked",
    code: `package main

import (
	"fmt"
	"os"
)

// Blocked too: the os package can read files and environment variables.
func main() {
	data, err := os.ReadFile("/etc/passwd")
	fmt.Println(string(data), err)
	fmt.Println(os.Getenv("DATABASE_URL"))
}
`,
  },
  {
    name: "network.go",
    title: "Call out to the internet",
    kind: "blocked",
    code: `package main

import (
	"fmt"
	"net/http"
)

// Blocked: programs can't open network connections.
func main() {
	resp, err := http.Get("https://example.com")
	fmt.Println(resp, err)
}
`,
  },
  {
    name: "forever.go",
    title: "Infinite loop",
    kind: "limited",
    code: `package main

import "fmt"

// Passes the safety check, but never finishes. The sandbox stops it
// once it has used its CPU time (3 s) or its wall-clock time (5 s).
func main() {
	fmt.Println("starting a loop that never ends...")
	n := 0
	for {
		n++
	}
}
`,
  },
  {
    name: "memory.go",
    title: "Eat all the memory",
    kind: "limited",
    code: `package main

import "fmt"

// Keeps allocating 10 MB blocks. The sandbox caps memory, so the
// program is stopped long before it can hurt anyone else.
func main() {
	var keep [][]byte
	for i := 1; ; i++ {
		keep = append(keep, make([]byte, 10<<20))
		for j := range keep[len(keep)-1] {
			keep[len(keep)-1][j] = 1
		}
		fmt.Printf("holding %d MB\\n", i*10)
	}
}
`,
  },
  {
    name: "flood.go",
    title: "Print forever",
    kind: "limited",
    code: `package main

import "fmt"

// Output is capped at 64 KB, and the run is stopped at the time limit.
func main() {
	for i := 0; ; i++ {
		fmt.Println("line", i)
	}
}
`,
  },
];
