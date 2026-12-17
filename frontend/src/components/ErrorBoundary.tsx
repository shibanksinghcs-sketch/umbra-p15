import { Component, type ErrorInfo, type ReactNode } from "react";

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = {
    hasError: false,
    message: "",
  };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      message: error.message || "Unexpected rendering error",
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error("UMBRA UI ErrorBoundary caught:", error, info.componentStack);
  }

  render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div className="rounded-lg border border-rose-800/70 bg-[#141118] p-6 text-slate-200">
          <h2 className="text-base font-semibold text-rose-300">
            View failed to render
          </h2>
          <p className="mt-2 font-mono text-xs text-slate-400">
            {this.state.message}
          </p>
          <button
            type="button"
            onClick={() => this.setState({ hasError: false, message: "" })}
            className="mt-4 rounded border border-[#2f3d4f] bg-[#1b2430] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-[#232e3d]"
          >
            Retry view
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
