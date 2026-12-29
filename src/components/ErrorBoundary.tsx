import { Component, type ErrorInfo, type ReactNode } from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      message: error?.message || 'An unexpected interface error occurred.',
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('[FactoryOps Guardian] Uncaught UI error:', error, info.componentStack);
  }

  handleReload = () => {
    this.setState({ hasError: false, message: '' });
    window.location.reload();
  };

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-[#FAFCF9] text-[#17212B] flex items-center justify-center p-6">
          <div className="w-full max-w-md rounded-xl border border-[#E5EAE8] bg-white p-6 space-y-4 shadow-[0_2px_8px_rgba(23,33,43,0.06)]">
            <div className="flex items-start gap-3">
              <span className="inline-flex h-10 w-10 items-center justify-center rounded-lg bg-[#FFFBEB] border border-[#FDE68A] text-[#B45309] shrink-0">
                <AlertTriangle className="h-5 w-5" />
              </span>
              <div className="space-y-1">
                <h1 className="text-[16px] font-semibold text-[#17212B]">
                  Interface Interrupted
                </h1>
                <p className="text-[13px] text-[#64748B] leading-relaxed">
                  {this.state.message}
                </p>
              </div>
            </div>
            <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#E5EAE8]">
              <button
                type="button"
                onClick={() => this.setState({ hasError: false, message: '' })}
                className="rounded-lg border border-[#E5EAE8] bg-white px-3.5 py-2 text-[12px] font-medium text-[#475569] hover:bg-[#F4F7F6] transition-colors"
              >
                Dismiss
              </button>
              <button
                type="button"
                onClick={this.handleReload}
                className="inline-flex items-center gap-1.5 rounded-lg bg-[#087EAF] px-3.5 py-2 text-[12px] font-medium text-white hover:bg-[#086B96] transition-colors"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Reload Workspace
              </button>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
