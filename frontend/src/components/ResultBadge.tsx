type Props = { result: "true" | "false" | "n/a" };

export default function ResultBadge({ result }: Props) {
  const color = result === "true" ? "red" : result === "false" ? "green" : "gray";
  return <span style={{ color }}>{result.toUpperCase()}</span>;
}
