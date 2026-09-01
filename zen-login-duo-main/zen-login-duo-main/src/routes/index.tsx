import { createFileRoute } from "@tanstack/react-router";
import { Moon, Sun } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";

import skull from "@/assets/skull-exact.png";
import { CircuitBackground } from "@/components/CircuitBackground";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "Welcome — Sign in" },
      {
        name: "description",
        content:
          "Sign in to your account — a playful circuit-board login with light and dark modes.",
      },
      { property: "og:title", content: "Welcome — Sign in" },
      {
        property: "og:description",
        content:
          "Sign in to your account — a playful circuit-board login with light and dark modes.",
      },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: LoginPage,
});

function LoginPage() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [isDark, setIsDark] = useState(false);

  useEffect(() => {
    setIsDark(document.documentElement.classList.contains("dark"));
  }, []);

  function toggleTheme() {
    const next = !isDark;
    setIsDark(next);
    document.documentElement.classList.toggle("dark", next);
    window.localStorage.setItem("theme", next ? "dark" : "light");
  }

  function handleSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!email || !password) return;
    setSubmitted(true);
  }

  return (
    <main className="relative flex min-h-screen items-center justify-center overflow-hidden bg-background px-4 py-12 transition-colors duration-300">
      <CircuitBackground />

      <button
        type="button"
        onClick={toggleTheme}
        aria-label={isDark ? "Switch to light mode" : "Switch to dark mode"}
        className="absolute right-4 top-4 z-20 grid size-11 place-items-center rounded-full bg-go text-go-foreground shadow-md transition-transform duration-150 hover:scale-110 hover:brightness-110 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-ring active:scale-95 sm:right-6 sm:top-6"
      >
        {isDark ? <Sun size={20} /> : <Moon size={20} />}
      </button>

      <section className="relative z-10 flex w-full max-w-sm flex-col items-center text-center sm:max-w-md">
        <h1 className="font-display text-5xl font-extralight tracking-tight text-foreground sm:text-7xl">
          Welcome,
        </h1>
        <p className="mt-3 font-display text-xl font-extralight italic tracking-wide text-muted-foreground sm:text-2xl">
          let the autopsy begin!
        </p>

        <img
          src={skull}
          alt="Circuit skull mascot"
          width={1024}
          height={1024}
          className="animate-float mt-8 w-36 drop-shadow-lg sm:mt-10 sm:w-48"
        />

        {submitted ? (
          <p
            role="status"
            className="mt-8 w-full rounded-2xl border-2 border-field-border bg-field px-6 py-5 font-display text-lg text-field-foreground shadow-md"
          >
            Signed in as <span className="font-medium">{email}</span> ⚡
          </p>
        ) : (
          <form
            onSubmit={handleSubmit}
            className="mt-8 flex w-full flex-col items-center sm:mt-10"
          >
            <div className="w-full overflow-hidden rounded-2xl border-2 border-field-border bg-field shadow-md">
            <label htmlFor="email" className="sr-only">
                admin
              </label>
              <input
                id="email"
                name="email"
                type="email"
                autoComplete="email"
                required
                placeholder="admin"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full bg-transparent px-5 py-4 font-display text-base text-field-foreground outline-none placeholder:text-field-foreground/70 sm:text-lg"
              />
              <div className="h-0.5 w-full bg-field-border" aria-hidden="true" />
              <label htmlFor="password" className="sr-only">
                sandframe
              </label>
              <input
                id="password"
                name="password"
                type="password"
                autoComplete="current-password"
                required
                placeholder="sandframe"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full bg-transparent px-5 py-4 font-display text-base text-field-foreground outline-none placeholder:text-field-foreground/70 sm:text-lg"
              />
            </div>

            <button
              type="submit"
              className="mt-8 rounded-xl bg-go px-12 py-3 font-display text-xl font-light tracking-wide text-go-foreground shadow-md transition-transform duration-150 hover:scale-105 hover:brightness-110 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-ring active:scale-95"
            >
              go
            </button>
          </form>
        )}
      </section>
    </main>
  );
}
