import { mock } from 'bun:test'

export const useFetchWithPaginationMock = (options = {}) => ({
  error: null,
  isEmpty: false,
  isLoadingMore: false,
  isReachingEnd: true,
  loadMore: mock(() => {}),
  pageCount: 1,
  pageSWRs: [],
  pages: null,
  ...options,
})
