// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Hanzo AI Inc

import { Button, Flex, Text } from '@traefiklabs/faency'
import { type ComponentProps, type ReactNode } from 'react'

export type IconButtonProps = ComponentProps<typeof Button> & {
  icon: ReactNode
  text?: string
  gap?: 1 | 2
}

export default function IconButton({ icon, text, gap = 2, css, ...buttonProps }: IconButtonProps) {
  return (
    <Button variant="primary" size="large" css={{ borderRadius: 0, ...css }} {...buttonProps}>
      <Flex align="center" justify="between" gap={gap}>
        {icon}
        {text ? <Text css={{ color: 'currentColor', paddingTop: '1px' }}>{text}</Text> : null}
      </Flex>
    </Button>
  )
}
