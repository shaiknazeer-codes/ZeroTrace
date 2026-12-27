import {origins,type Run} from "./model";

export default function Origin({source}:{source:Run["source"]}) {
  const colors={fixture:"bg-violet-400/15 text-violet-200",owner:"bg-teal-400/15 text-teal-200",
    import:"bg-sky-400/15 text-sky-200"};
  return <span className={"inline-block rounded-md px-2 py-1 text-xs font-medium "+colors[source]}>{origins[source]}</span>;
}
